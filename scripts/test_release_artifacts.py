# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Fail-closed structural checks for the tag-release artifact contract.

These run in the tag preflight job, before GoReleaser can upload a release. The
checks intentionally inspect the workflow source rather than relying on a
successful prior run: a future edit that drops one architecture, swaps a tool
for a floating version, or stops publishing an image SBOM must block the tag
that introduced the drift.
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from scripts.chart_changes_version import changes_appversion
from scripts.yaml_contracts import WorkflowLoader


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/release.yaml"
GORELEASER = ROOT / ".goreleaser.yaml"
RUNTIME_DOCKERFILES = (ROOT / "Dockerfile", ROOT / "Dockerfile.goreleaser")
CHART = ROOT / "charts/pipelock/Chart.yaml"
MANUAL_CHART_WORKFLOW = ROOT / ".github/workflows/publish-chart.yaml"
WORKFLOWS_DIR = ROOT / ".github/workflows"

GORELEASER_VERSION = "v2.15.4"
GORELEASER_LINUX_AMD64_SHA256 = "aae00c71a4a6d55e08cce9273a1516bdce33c1e07cffb7e502fa6fec4377dede"
SYFT_VERSION = "v1.50.0"
SYFT_LINUX_AMD64_SHA256 = "bf7b29ff57f06da30918266a0e1c2885a8f99784798d1bdb1628886aa015d788"
COSIGN_VERSION = "v2.6.5"
COSIGN_LINUX_AMD64_SHA256 = "c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644"
CYCLONEDX_GOMOD_VERSION = "v1.10.0"
CYCLONEDX_GOMOD_LINUX_AMD64_SHA256 = "5cce8ae99a5181be6a610ea5ed9ca9d596937cc04dc1a8f6f6b5e462d8c9900e"
CRANE_VERSION = "v0.21.9"
CRANE_LINUX_AMD64_SHA256 = "5c16d8ddb971cb1d5e6ed8b1e743da8224414eeba2c2762d8f1a61b2f095699e"

# Repository names inside the release namespace. The namespace itself is
# resolved per run from the releasing repository; see
# test_image_namespace_follows_the_releasing_repository.
PLATFORM_ARTIFACTS = {
    "pipelock": "pipelock",
    "pipelock_init": "pipelock-init",
    "license_service": "pipelock-license-service",
}
GORELEASER_NAMESPACE = "{{ .Env.IMAGE_NAMESPACE }}"
WORKFLOW_NAMESPACE = "${IMAGE_NAMESPACE}"
BUILD_NAMESPACE_EXPR = "${{ needs.release-preflight.outputs.image_namespace }}"
CHART_NAMESPACE_EXPR = "${{ needs.release-promote.outputs.image_namespace }}"
ATTESTATION_NAMES = {
    "pipelock": "pipelock",
    "pipelock_init": "pipelock-init",
    "license_service": "license-service",
}
BUNDLE_NAMES = {
    "pipelock": "pipelock",
    "pipelock_init": "pipelock-init",
    "license_service": "pipelock-license-service",
}
INDEX_ATTESTATION_IDS = (
    "attest-pipelock-container",
    "attest-pipelock-init-container",
    "attest-license-service-container",
)
ARCHIVE_ATTESTATION_IDS = ("attest-binaries", "attest-checksums", "attest-sbom")
IMAGE_SBOM_ATTESTATION_IDS = (
    "attest-pipelock-amd64-sbom",
    "attest-pipelock-arm64-sbom",
    "attest-pipelock-init-amd64-sbom",
    "attest-pipelock-init-arm64-sbom",
    "attest-license-service-amd64-sbom",
    "attest-license-service-arm64-sbom",
)


def workflow_events(document: object) -> set[str]:
    """Return a workflow's trigger names from any of the three accepted forms."""
    triggers = document.get("on") if isinstance(document, dict) else None
    if isinstance(triggers, dict):
        return set(triggers)
    if isinstance(triggers, list):
        return {str(entry) for entry in triggers}
    if isinstance(triggers, str):
        return {triggers}
    return set()


def grants_package_write(block: object) -> bool:
    """Report whether a permissions block hands the run registry write access."""
    if isinstance(block, str):
        return block == "write-all"
    if isinstance(block, dict):
        return block.get("packages") == "write"
    return False


def load_workflow(path: Path) -> object:
    """Load core workflow scalar types and reject duplicate mapping keys."""
    return yaml.load(path.read_text(encoding="utf-8"), Loader=WorkflowLoader)


class TestReleaseArtifacts(unittest.TestCase):
    def test_scratch_images_use_a_non_go_init(self) -> None:
        """Keep the published binary out of PID 1 in a new PID namespace."""
        expected_tini_copies = {
            "Dockerfile": "COPY --from=builder /sbin/tini-static /sbin/tini-static",
            "Dockerfile.goreleaser": "COPY --from=certs /sbin/tini-static /sbin/tini-static",
        }
        for dockerfile in RUNTIME_DOCKERFILES:
            with self.subTest(dockerfile=dockerfile.name):
                source = dockerfile.read_text(encoding="utf-8")
                self.assertIn("tini-static=0.19.0-r3", source)
                self.assertIn(expected_tini_copies[dockerfile.name], source)
                self.assertIn("/sbin/tini-static", source)
                self.assertIn(
                    'ENTRYPOINT ["/sbin/tini-static", "--", "/pipelock"]', source
                )

    def test_chart_has_no_branch_selectable_manual_publisher(self) -> None:
        self.assertFalse(
            MANUAL_CHART_WORKFLOW.exists(),
            "chart publication must stay in the tag release path; a manual workflow can run branch-selected code",
        )

    def test_tap_preflight_is_not_manually_dispatched(self) -> None:
        document = load_workflow(WORKFLOWS_DIR / "homebrew-tap-preflight.yaml")
        events = workflow_events(document)
        self.assertIn("schedule", events)
        self.assertNotIn(
            "workflow_dispatch",
            events,
            "a manual run would let the selected branch receive the tap credential",
        )
        self.assertNotIn(
            "pull_request",
            events,
            "a pull request would let the head branch receive the tap credential",
        )
        self.assertNotIn(
            "pull_request_target",
            events,
            "a pull request would let the head branch receive the tap credential",
        )

    def test_no_workflow_pairs_a_manual_trigger_with_package_write(self) -> None:
        """The class behind the deleted chart publisher, not just that one file.

        A manual dispatch lets the person starting the run choose the branch,
        and the branch then supplies the code that spends whatever authority the
        run holds. Naming one file cannot say anything about the next workflow
        that reaches for `packages: write`, so this reads the pairing itself.

        It is deliberately narrow, and the filename check above is not redundant
        with it: this sees only authority granted through GITHUB_TOKEN
        permissions. A manual publisher authenticating with a stored registry
        token declares no permissions at all and would pass here.
        """
        offenders = []
        for path in sorted(WORKFLOWS_DIR.glob("*.y*ml")):
            document = load_workflow(path)
            if not isinstance(document, dict):
                continue
            if "workflow_dispatch" not in workflow_events(document):
                continue
            blocks = [document.get("permissions")]
            jobs = document.get("jobs")
            if isinstance(jobs, dict):
                blocks.extend(job.get("permissions") for job in jobs.values() if isinstance(job, dict))
            if any(grants_package_write(block) for block in blocks):
                offenders.append(path.name)
        self.assertEqual(
            offenders,
            [],
            "a manually dispatched workflow must not hold packages: write; "
            "publish from the tag release path instead",
        )

    def test_chart_changes_version_is_scoped_to_annotation(self) -> None:
        chart = """description: Pipelock appVersion 9.9.9. Decoy.\nannotations:\n  artifacthub.io/changes: |\n    - kind: fixed\n      note: description: Pipelock appVersion 8.8.8. Nested decoy.\n      description: Pipelock appVersion 3.4.0. Real notes.\n  artifacthub.io/containsSecurityUpdates: \"true\"\n"""
        self.assertEqual(changes_appversion(chart), "3.4.0")

    def test_chart_changes_version_rejects_match_outside_annotation(self) -> None:
        chart = """description: Pipelock appVersion 9.9.9. Decoy.\nannotations:\n  artifacthub.io/changes: |\n    - kind: fixed\n      description: Notes without a version marker.\n  artifacthub.io/containsSecurityUpdates: \"true\"\n"""
        self.assertEqual(changes_appversion(chart), "")

    def test_chart_changes_version_matches_real_chart_appversion(self) -> None:
        chart_text = CHART.read_text(encoding="utf-8")
        chart = yaml.safe_load(chart_text)
        self.assertEqual(changes_appversion(chart_text), str(chart["appVersion"]))

    def test_chart_changes_version_accepts_prerelease(self) -> None:
        chart = """annotations:
  artifacthub.io/changes: |
    - kind: fixed
      description: Pipelock appVersion 3.5.0-preview.1. Candidate notes.
"""
        self.assertEqual(changes_appversion(chart), "3.5.0-preview.1")

    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = WORKFLOW.read_text(encoding="utf-8")
        cls.goreleaser = GORELEASER.read_text(encoding="utf-8")

    def test_goreleaser_is_exactly_pinned_and_self_reports(self) -> None:
        self.assertIn(f"GORELEASER_VERSION: {GORELEASER_VERSION}", self.workflow)
        self.assertIn(
            f"GORELEASER_LINUX_AMD64_SHA256: {GORELEASER_LINUX_AMD64_SHA256}",
            self.workflow,
        )
        self.assertIn('gh release download "$GORELEASER_VERSION"', self.workflow)
        self.assertIn("--repo goreleaser/goreleaser", self.workflow)
        self.assertIn("sha256sum --check", self.workflow)
        self.assertIn('got="$($tool_dir/goreleaser --version', self.workflow)
        self.assertIn('test "$got" = "$expected"', self.workflow)
        self.assertIn("run: goreleaser release --clean --draft", self.workflow)
        self.assertNotIn("version: '~> v2'", self.workflow)

        for repository_name in PLATFORM_ARTIFACTS.values():
            repository = f"{GORELEASER_NAMESPACE}/{repository_name}"
            self.assertIn(f'"{repository}:{{{{ .Version }}}}-staging-amd64"', self.goreleaser)
            self.assertIn(f'"{repository}:{{{{ .Version }}}}-staging-arm64"', self.goreleaser)
            self.assertIn(f'name_template: "{repository}:{{{{ .Version }}}}-staging"', self.goreleaser)
            self.assertNotIn(f'name_template: "{repository}:{{{{ .Version }}}}"', self.goreleaser)
            self.assertNotIn(f'name_template: "{repository}:latest"', self.goreleaser)

    def test_homebrew_formula_is_generated_without_build_time_publication(self) -> None:
        config = yaml.safe_load(self.goreleaser)
        brews = config.get("brews", [])
        self.assertEqual(len(brews), 1)
        self.assertTrue(brews[0].get("skip_upload") is True)
        self.assertEqual(brews[0].get("directory"), "Formula")

    def test_tap_token_reaches_only_the_protected_publish_step(self) -> None:
        """The tap credential is what makes "generates but does not publish" real.

        `skip_upload` is a GoReleaser setting, so on its own it is a promise in a
        config file. Withholding the tap token from the build job is the part
        that cannot be undone by a config edit, and it is worth asserting
        separately because a token quietly restored to the GoReleaser step would
        make the separation cosmetic while every other check here still passed.
        """
        parsed = load_workflow(WORKFLOW)
        holders = []
        # Keep workflow and job scopes separate even for a job named workflow.
        scopes = [("workflow", {k: v for k, v in parsed.items() if k != "jobs"}, ())]
        for job_name, job in parsed["jobs"].items():
            scopes.append((job_name, {k: v for k, v in job.items() if k != "steps"}, ("jobs", job_name)))
        def expressions(value, path=()):
            """Read braced expressions and GitHub's implicit job/step if expressions."""
            if isinstance(value, dict):
                for key, child in value.items():
                    yield from expressions(child, (*path, key))
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    yield from expressions(child, (*path, index))
            elif isinstance(value, str):
                implicit_if = (
                    path[:1] == ("jobs",) and path[-1:] == ("if",)
                    and (len(path) == 3 or (len(path) == 5 and path[2] == "steps"))
                )
                if implicit_if and "${{" not in value:
                    yield value
                else:
                    # Quoted expression strings may contain closing braces.
                    yield from re.findall(r"\$\{\{((?:'(?:[^']|'')*'|[^'])*?)\}\}", value, re.DOTALL)

        def expression_code(expression):
            """Remove quoted literals and whitespace before checking context tokens."""
            return re.sub(r"\s+", "", re.sub(r"'(?:[^']|'')*'", "''", expression))

        def holds_tap_token(value, path=()):
            """Recognize credential bindings and named secret access, not prose or vars."""
            if isinstance(value, dict):
                return any(
                    str(key).upper() == "HOMEBREW_TAP_TOKEN" or holds_tap_token(child, (*path, key))
                    for key, child in value.items()
                )
            if isinstance(value, list):
                return any(holds_tap_token(child, (*path, index)) for index, child in enumerate(value))
            return any(
                re.search(
                    r"(?<![\w.-])secrets\.HOMEBREW_TAP_TOKEN(?![\w-])",
                    expression_code(expression),
                    re.IGNORECASE,
                )
                for expression in expressions(value, path)
            )

        for scope, config, path in scopes:
            self.assertFalse(holds_tap_token(config, path), scope)

        # Conservatively require named dot access to secrets. Inspect decoded
        # strings so newlines stay whitespace. This is not an expression parser.
        # GitHub's expressions reference defines property dereference syntax;
        # its secrets reference defines case-insensitive secret names.
        whole_secrets = re.compile(
            r"(?<![\w.-])secrets\b(?!\.[a-z_][a-z0-9_-]*)", re.IGNORECASE
        )
        for text in expressions(parsed):
            expression = expression_code(text)
            self.assertIsNone(whole_secrets.search(expression))
        for job_name, job in parsed["jobs"].items():
            self.assertNotEqual(job.get("secrets"), "inherit", job_name)
            for index, step in enumerate(job.get("steps", [])):
                if holds_tap_token(step, ("jobs", job_name, "steps", index)):
                    holders.append((job_name, step.get("name", "")))
        self.assertEqual(
            holders,
            [
                ("release-publish", "Preflight Homebrew tap credential"),
                ("release-publish", "Publish Homebrew formula"),
            ],
        )

    def test_tap_token_guard_rejects_broader_secret_scopes(self) -> None:
        """Reject broad credential exposure while accepting unrelated workflow text."""
        parsed = load_workflow(WORKFLOW)
        mutations = {}
        for expression in (
            "${{ secrets.HOMEBREW_TAP_TOKEN }}",
            "${{ secrets.homebrew_tap_token }}",
            "${{ toJSON(secrets) }}",
            "${{ toJson(secrets) }}",
            "${{ toJSON (secrets) }}",
            "${{ toJSON(\nsecrets\n) }}",
            "${{ toJSON((secrets)) }}",
            "${{ SECRETS['HOMEBREW_TAP_TOKEN'] }}",
            "${{ (secrets)['HOMEBREW_TAP_TOKEN'] }}",
            "${{ github.event.client_payload.secrets.HOMEBREW_TAP_TOKEN || secrets.HOMEBREW_TAP_TOKEN }}",
            "${{ SECRETS . HOMEBREW_TAP_TOKEN }}",
        ):
            document = copy.deepcopy(parsed)
            document["env"] = {"EXPOSURE": expression}
            mutations[expression] = document
        for field in ("env", "with", "secrets", "outputs"):
            document = copy.deepcopy(parsed)
            document["jobs"]["release-build"][field] = {
                "EXPOSURE": "${{ secrets.HOMEBREW_TAP_TOKEN }}"
            }
            mutations[field] = document
        for field in ("container", "services"):
            document = copy.deepcopy(parsed)
            container = {"image": "alpine", "env": {
                "EXPOSURE": "${{ secrets.HOMEBREW_TAP_TOKEN }}"
            }}
            document["jobs"]["release-build"][field] = (
                container if field == "container" else {"service": container}
            )
            mutations[field] = document
        document = copy.deepcopy(parsed)
        document["jobs"]["release-build"]["secrets"] = "inherit"
        mutations["inherit"] = document
        document = copy.deepcopy(parsed)
        document["env"] = {"EXPOSURE": "${{ secrets.HOMEBREW_TAP_TOKEN }}"}
        document["jobs"]["workflow"] = {"runs-on": "ubuntu-latest", "steps": []}
        mutations["job named workflow"] = document
        document = copy.deepcopy(parsed)
        document["jobs"]["release-build"]["steps"][0]["env"] = {
            "EXPOSURE": "${{ secrets.homebrew_tap_token }}"
        }
        mutations["build step"] = document
        document = copy.deepcopy(parsed)
        document["jobs"]["release-build"]["steps"][0]["env"] = {
            "HOMEBREW_TAP_TOKEN": "${{ secrets.OTHER_TOKEN }}"
        }
        mutations["credential binding"] = document
        document = copy.deepcopy(parsed)
        document["jobs"]["release-build"]["steps"][0]["name"] = "${{ secrets.HOMEBREW_TAP_TOKEN }}"
        mutations["step name"] = document
        for field in ("continue-on-error", "if", "working-directory", "shell", "timeout-minutes"):
            document = copy.deepcopy(parsed)
            document["jobs"]["release-build"]["steps"][0][field] = "${{ secrets.HOMEBREW_TAP_TOKEN }}"
            mutations["step " + field] = document
        for scope in ("job", "step"):
            document = copy.deepcopy(parsed)
            target = document["jobs"]["release-build"]
            if scope == "step":
                target = target["steps"][0]
            target["if"] = "contains(toJSON(secrets), 'example')"
            mutations[scope + " implicit if"] = document
            document = copy.deepcopy(document)
            target = document["jobs"]["release-build"]
            if scope == "step":
                target = target["steps"][0]
            target["if"] = "secrets.HOMEBREW_TAP_TOKEN != ''"
            mutations[scope + " implicit named token"] = document
        document = copy.deepcopy(parsed)
        document["jobs"]["release-build"]["steps"][0]["run"] = "echo ${{ format('}}', toJSON(secrets)) }}"
        mutations["quoted closing braces"] = document

        for label, document in mutations.items():
            with self.subTest(mutation=label):
                with mock.patch(__name__ + ".load_workflow", return_value=document):
                    with self.assertRaises(AssertionError):
                        self.test_tap_token_reaches_only_the_protected_publish_step()

        document = copy.deepcopy(parsed)
        document["env"] = {"METADATA": "${{ toJSON(github) }}"}
        document["jobs"]["workflow"] = {"runs-on": "ubuntu-latest", "steps": []}
        document["jobs"]["release-build"]["steps"][0]["name"] = "Explain secrets handling"
        document["jobs"]["release-build"]["steps"][0]["run"] = "echo 'secrets documentation'\necho ${{ 'secrets' }}"
        document["jobs"]["release-build"]["steps"][0]["if"] = "${{ vars.HOMEBREW_TAP_TOKEN_ENABLED == 'true' }}"
        document["jobs"]["release-build"]["steps"][0]["name"] = "Explain HOMEBREW_TAP_TOKEN handling"
        document["jobs"]["release-build"]["steps"][0]["run"] += "\necho ${{ 'secrets.HOMEBREW_TAP_TOKEN' }}"
        with mock.patch(__name__ + ".load_workflow", return_value=document):
            self.test_tap_token_reaches_only_the_protected_publish_step()

        for expression in (
            "${{ github.event.client_payload.secrets.HOMEBREW_TAP_TOKEN }}",
            "${{ github.event.client_payload . secrets . HOMEBREW_TAP_TOKEN }}",
            "${{ toJSON(github.event.client_payload.secrets) }}",
            "${{ vars.HOMEBREW_TAP_TOKEN_ENABLED == 'true' }}",
        ):
            document = copy.deepcopy(parsed)
            document["jobs"]["release-build"]["steps"][0]["env"] = {"METADATA": expression}
            with self.subTest(noncredential=expression):
                with mock.patch(__name__ + ".load_workflow", return_value=document):
                    self.test_tap_token_reaches_only_the_protected_publish_step()

    def test_preflight_installs_the_pinned_go_before_the_readiness_gate(self) -> None:
        # The gate's release-surface registry runs the runtime stats test, so a
        # preflight without a toolchain step fails after the tag is cut.
        steps = yaml.load(self.workflow, Loader=WorkflowLoader)["jobs"]["release-preflight"]["steps"]
        gate = [i for i, step in enumerate(steps) if step.get("name") == "Release-readiness gate"]
        setup = [i for i, step in enumerate(steps) if str(step.get("uses", "")).startswith("actions/setup-go@")]
        self.assertEqual(len(gate), 1)
        self.assertEqual(len(setup), 1)
        self.assertLess(setup[0], gate[0])
        self.assertEqual(steps[setup[0]]["with"]["go-version"], "1.26.12")
        self.assertIn('"go1.26.12"', steps[setup[0] + 1]["run"])

    def test_image_namespace_follows_the_releasing_repository(self) -> None:
        parsed = yaml.load(self.workflow, Loader=WorkflowLoader)
        jobs = parsed["jobs"]
        preflight = jobs["release-preflight"]
        self.assertEqual(
            preflight["outputs"]["image_namespace"],
            "${{ steps.release-identity.outputs.image_namespace }}",
        )
        resolve = [step for step in preflight["steps"] if step.get("id") == "release-identity"]
        self.assertEqual(len(resolve), 1)
        self.assertEqual(resolve[0]["env"], {"REPOSITORY": "${{ github.repository }}"})
        self.assertIn('scripts/release-image-namespace.sh "$REPOSITORY"', resolve[0]["run"])
        gate = [i for i, step in enumerate(preflight["steps"]) if step.get("name") == "Release-readiness gate"]
        self.assertEqual(len(gate), 1)
        self.assertLess(preflight["steps"].index(resolve[0]), gate[0])

        # Each job reads the namespace from the job before it; none recomputes it.
        sources = {
            "release-build": "needs.release-preflight.outputs.image_namespace",
            "release-promote": "needs.release-build.outputs.image_namespace",
            "release-publish-chart": "needs.release-promote.outputs.image_namespace",
            "release-point-latest": "needs.release-build.outputs.image_namespace",
        }
        for job_name, source in sources.items():
            job = jobs[job_name]
            self.assertEqual(job["env"]["IMAGE_NAMESPACE"], "${{ " + source + " }}", job_name)
            self.assertIn(source.split(".")[1], job["needs"], job_name)
        for job_name in ("release-build", "release-promote"):
            self.assertEqual(
                jobs[job_name]["outputs"]["image_namespace"],
                jobs[job_name]["env"]["IMAGE_NAMESPACE"],
                job_name,
            )

        # The packaged chart defaults to the release namespace, proven by a render.
        package = [step for step in jobs["release-build"]["steps"] if step.get("name") == "Package Helm chart"]
        self.assertEqual(len(package), 1)
        package_run = package[0]["run"]
        self.assertIn('helm package "$chart_src"', package_run)
        self.assertNotIn("helm package charts/pipelock", package_run)
        self.assertIn('to="  repository: ${IMAGE_NAMESPACE}/pipelock"', package_run)
        self.assertIn('image: \\"${IMAGE_NAMESPACE}/pipelock:${app_version}\\"', package_run)

        # The chart's provenance check names the repository that ran the release.
        self.assertIn('--repo "$GITHUB_REPOSITORY"', self.workflow)
        self.assertIn('--signer-workflow "${GITHUB_REPOSITORY}/.github/workflows/release.yaml"', self.workflow)

        # No image, chart or label still names a fixed account.
        # The one permitted mention is the committed chart default the package
        # step locates and replaces.
        self.assertEqual(self.workflow.lower().count("ghcr.io/pipelab-org"), 1)
        self.assertIn("default_line='  repository: ghcr.io/pipelab-org/pipelock'", self.workflow)
        chart_repository = yaml.load(
            (ROOT / "charts/pipelock/values.yaml").read_text(encoding="utf-8"), Loader=WorkflowLoader,
        )["image"]["repository"]
        sidecar_source = (ROOT / "internal/cli/setup/sidecar_patch.go").read_text(encoding="utf-8")
        sidecar_repository = re.search(r'defaultImageRepo = "([^"]+)"', sidecar_source)
        self.assertIsNotNone(sidecar_repository, "sidecar default image repository is missing")
        self.assertEqual(sidecar_repository.group(1), chart_repository)
        self.assertNotIn("ghcr.io/luckypipewrench", self.goreleaser.lower())
        self.assertIn(
            "image.source=https://github.com/{{ .Env.GITHUB_REPOSITORY }}",
            self.goreleaser,
        )
        self.assertNotIn("image.source=https://github.com/luckyPipewrench", self.goreleaser)

    @unittest.skipIf(os.name == "nt", "release workflow guard requires bash")
    def test_chart_namespace_guard_rejects_missing_or_malformed_values(self) -> None:
        jobs = yaml.load(self.workflow, Loader=WorkflowLoader)["jobs"]
        package = next(
            step for step in jobs["release-build"]["steps"]
            if step.get("name") == "Package Helm chart"
        )["run"]
        start = package.index('[[ "$IMAGE_NAMESPACE" =~')
        guard = package[start:package.index('chart_src=', start)]
        valid = ("ghcr.io/luckypipewrench", "ghcr.io/pipelab-org")
        invalid = (None, "", "ghcr.io/", "/pipelock", "ghcr.io/pipelab-org/pipelock",
                   " ghcr.io/pipelab-org", "ghcr.io/pipelab-org\n", "ghcr.io/Pipelab-org")
        for namespace in (*valid, *invalid):
            with self.subTest(namespace=namespace):
                env = {} if namespace is None else {"IMAGE_NAMESPACE": namespace}
                result = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", guard],
                    env=env, capture_output=True, text=True, timeout=5, check=False,
                )
                if namespace in valid:
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                else:
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_release_waits_for_customer_verifier_install_gate(self) -> None:
        preflight = yaml.load(self.workflow, Loader=WorkflowLoader)["jobs"]["release-preflight"]
        checkout = next(
            step for step in preflight["steps"]
            if str(step.get("uses", "")).startswith("actions/checkout@")
        )
        self.assertEqual(checkout["with"].get("fetch-depth"), 0)
        preflight_script = (ROOT / "scripts/check-release-ready.sh").read_text(encoding="utf-8")
        self.assertIn(
            '"$REPO_ROOT/scripts/release-verifier-install-gate.sh" --tag "$VERSION" --preflight-only',
            preflight_script,
        )

        gate = self.workflow.index("  release-verifier-install:")
        release_build = self.workflow.index("\n  release-build:\n", gate)
        gate_block = self.workflow[gate:release_build]

        self.assertIn("needs: [release-preflight]", gate_block)
        self.assertIn("fetch-depth: 0", gate_block)
        self.assertIn(
            'scripts/release-verifier-install-gate.sh --tag "$GITHUB_REF_NAME"',
            gate_block,
        )
        self.assertIn(
            "needs: [release-preflight, release-tests, release-verifier-install, release-freeze]",
            self.workflow[release_build:],
        )

    @unittest.skipIf(os.name == "nt", "check-release-ready.sh requires bash")
    def test_check_release_ready_propagates_verifier_preflight_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            (stage / "scripts").mkdir()
            (stage / "charts" / "pipelock").mkdir(parents=True)
            (stage / "release").mkdir()
            (stage / "CHANGELOG.md").write_text("## [3.10.0] - 2026-12-31\n", encoding="utf-8")
            (stage / "charts" / "pipelock" / "Chart.yaml").write_text(
                "version: 3.10.0\nappVersion: \"3.10.0\"\n", encoding="utf-8",
            )
            shutil.copy2(ROOT / "scripts/check-release-ready.sh", stage / "scripts/check-release-ready.sh")
            shutil.copy2(ROOT / "scripts/release-floating-tag.sh", stage / "scripts/release-floating-tag.sh")
            shutil.copy2(ROOT / "scripts/release-verifier-install-gate.sh", stage / "scripts/release-verifier-install-gate.sh")
            shutil.copy2(ROOT / "scripts/release-verifier-install-gate-lib.sh", stage / "scripts/release-verifier-install-gate-lib.sh")
            for rel in (
                "sdk/verifiers/ts/package.json",
                "sdk/verifiers/ts/package-lock.json",
                "sdk/verifiers/rust/Cargo.toml",
                "sdk/verifiers/rust/Cargo.lock",
            ):
                dst = stage / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, dst)
            inventory = json.loads((ROOT / "release/verifier-installers.json").read_text(encoding="utf-8"))
            inventory["release_blocked"] = True
            (stage / "release/verifier-installers.json").write_text(json.dumps(inventory), encoding="utf-8")
            (stage / "scripts/__init__.py").write_text("", encoding="utf-8")
            for mod in ("test_ci_test_packages", "test_release_test_plan", "test_release_artifacts", "test_release_doc_versions"):
                (stage / "scripts" / f"{mod}.py").write_text(
                    "import unittest\nclass Stub(unittest.TestCase):\n    def test_ok(self):\n        pass\n",
                    encoding="utf-8",
                )
            (stage / "scripts/chart_changes_version.py").write_text("print('3.10.0')\n", encoding="utf-8")
            (stage / "scripts/release_doc_versions.py").write_text("import sys; sys.exit(0)\n", encoding="utf-8")
            git_env = dict(os.environ)
            git_env["GIT_CONFIG_GLOBAL"] = os.devnull
            git_env["GIT_CONFIG_SYSTEM"] = os.devnull
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=stage, env=git_env, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=stage, env=git_env, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=stage, env=git_env, check=True)
            subprocess.run(["git", "add", "."], cwd=stage, env=git_env, check=True)
            subprocess.run(
                [
                    "git",
                    "-c",
                    "commit.gpgSign=false",
                    "-c",
                    f"core.hooksPath={os.devnull}",
                    "commit",
                    "-qm",
                    "init",
                ],
                cwd=stage,
                env=git_env,
                check=True,
            )

            env = dict(os.environ)
            env["PIPELOCK_ALLOW_EMPTY_KEYRING"] = "1"
            result = subprocess.run(
                ["bash", str(stage / "scripts/check-release-ready.sh"), "v3.10.0"],
                cwd=stage, env=env, capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("release is explicitly blocked", result.stderr)
            self.assertIn("release-ready gate: FAILED", result.stderr)

    def test_other_release_tools_are_exactly_pinned_and_verified(self) -> None:
        expected_tools = (
            (
                "COSIGN",
                COSIGN_VERSION,
                COSIGN_LINUX_AMD64_SHA256,
                "sigstore/cosign",
                "cosign-linux-amd64",
                'got="$($tool_dir/cosign version',
            ),
            (
                "CYCLONEDX_GOMOD",
                CYCLONEDX_GOMOD_VERSION,
                CYCLONEDX_GOMOD_LINUX_AMD64_SHA256,
                "CycloneDX/cyclonedx-gomod",
                "cyclonedx-gomod_",
                'got="$($tool_dir/cyclonedx-gomod version',
            ),
            (
                "CRANE",
                CRANE_VERSION,
                CRANE_LINUX_AMD64_SHA256,
                "google/go-containerregistry",
                "go-containerregistry_Linux_x86_64.tar.gz",
                'got="$($tool_dir/crane version)',
            ),
        )
        parsed = load_workflow(WORKFLOW)
        crane_install_jobs = []
        for job_name, job in parsed["jobs"].items():
            for step in job.get("steps", []):
                if not isinstance(step, dict):
                    continue
                env = step.get("env") or {}
                run = str(step.get("run", ""))
                if "CRANE_VERSION" in env or "google/go-containerregistry" in run:
                    crane_install_jobs.append(job_name)
                    self.assertEqual(env.get("CRANE_VERSION"), CRANE_VERSION, job_name)
                    self.assertEqual(
                        env.get("CRANE_LINUX_AMD64_SHA256"),
                        CRANE_LINUX_AMD64_SHA256,
                        job_name,
                    )
                    self.assertIn("--repo google/go-containerregistry", run, job_name)
                    self.assertIn("go-containerregistry_Linux_x86_64.tar.gz", run, job_name)
                    self.assertIn("sha256sum --check", run, job_name)
                    self.assertRegex(run, r'"?\$tool_dir/crane"? version', job_name)
                    self.assertIn('test ', run, job_name)
        self.assertEqual(
            crane_install_jobs,
            ["release-build", "release-promote", "release-publish-chart", "release-point-latest"],
        )
        for prefix, version, digest, repository, asset, version_check in expected_tools:
            start = self.workflow.index(f"{prefix}_VERSION: {version}")
            end = self.workflow.find("\n      - name:", start)
            block = self.workflow[start : end if end != -1 else len(self.workflow)]
            self.assertIn(f"{prefix}_LINUX_AMD64_SHA256: {digest}", block)
            self.assertIn(f"--repo {repository}", block)
            self.assertIn(asset, block)
            self.assertIn("sha256sum --check", block)
            self.assertIn(version_check, block)

        self.assertNotIn("go install github.com/CycloneDX", self.workflow)
        self.assertNotIn("go install github.com/google/go-containerregistry", self.workflow)

    def test_every_platform_is_resolved_from_the_staging_index(self) -> None:
        self.assertIn("Resolve release image platform digests", self.workflow)
        self.assertIn('for arch in amd64 arm64; do', self.workflow)
        self.assertIn('staging_tag="${TAG#v}-staging"', self.workflow)
        # The children come from the index digest that is attested and promoted,
        # never a second read of the mutable staging tag.
        self.assertIn('"$tool_dir/crane" manifest "${repository}@${index_digest}"', self.workflow)
        self.assertNotIn('"$tool_dir/crane" manifest "${repository}:${staging_tag}"', self.workflow)
        self.assertIn('"$tool_dir/crane" digest "${repository}:${staging_tag}-${arch}"', self.workflow)
        self.assertIn('is not the index child', self.workflow)
        for name, repository_name in PLATFORM_ARTIFACTS.items():
            self.assertIn(f'resolve_image {name} "{WORKFLOW_NAMESPACE}/{repository_name}"', self.workflow)
            for arch in ("amd64", "arm64"):
                self.assertIn(f"{name}_{arch}", self.workflow)

    def test_every_platform_image_gets_a_published_sbom(self) -> None:
        self.assertIn(f"SYFT_VERSION: {SYFT_VERSION}", self.workflow)
        self.assertIn(f"SYFT_LINUX_AMD64_SHA256: {SYFT_LINUX_AMD64_SHA256}", self.workflow)
        self.assertIn('gh release download "$SYFT_VERSION"', self.workflow)
        self.assertIn("--repo anchore/syft", self.workflow)
        self.assertIn('archive="syft_${SYFT_VERSION#v}_linux_amd64.tar.gz"', self.workflow)
        self.assertIn('got="$($tool_dir/syft version', self.workflow)
        self.assertIn('test "$got" = "$expected"', self.workflow)
        self.assertIn('"$tool_dir/syft" "registry:${image}@${digest}"', self.workflow)
        self.assertIn('gh release upload "$GITHUB_REF_NAME" "$output" --clobber', self.workflow)

        for name, stem in PLATFORM_ARTIFACTS.items():
            repository = f'"{WORKFLOW_NAMESPACE}/{stem}"'
            for arch in ("amd64", "arm64"):
                digest_var = f"{name.upper()}_{arch.upper()}_DIGEST"
                self.assertIn(
                    f"{digest_var}: ${{{{ steps.platform-digests.outputs.{name}_{arch} }}}}",
                    self.workflow,
                )
                output = f"sbom-{stem}-linux-{arch}.cdx.json"
                self.assertIn(
                    f"publish_sbom {repository} \"${digest_var}\" {output}",
                    self.workflow,
                )

    def _assert_attestation_contract(self, parsed: dict) -> None:
        """Discover producers; the next named boundary owns their completion."""
        boundaries = {
            "release-build": [
                "Verify attestation",
                "Verify Kubernetes image digest bundle attestation",
            ],
            "release-attest-chart": ["Verify Helm chart attestation"],
        }
        required = {
            "Verify attestation": {
                *ARCHIVE_ATTESTATION_IDS, *INDEX_ATTESTATION_IDS, *IMAGE_SBOM_ATTESTATION_IDS,
                *(f"attest-{name}-{arch}" for name in ATTESTATION_NAMES.values()
                  for arch in ("amd64", "arm64")),
            },
            "Verify Kubernetes image digest bundle attestation": {"attest-release-images"},
            "Verify Helm chart attestation": {"attest-helm-chart"},
        }
        for job_name in boundaries:
            self.assertIn(job_name, parsed["jobs"])
        for job_name, job in parsed["jobs"].items():
            steps = job.get("steps", [])
            ids = [step["id"] for step in steps if "id" in step]
            self.assertTrue(all(isinstance(value, str) and re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_-]*", value) for value in ids), "invalid step ID")
            self.assertEqual(len(ids), len(set(ids)), "duplicate step ID")
            producers = [i for i, step in enumerate(steps)
                         if str(step.get("uses", "")).split("@", 1)[0].lower().startswith("actions/attest")]
            if job_name not in boundaries:
                self.assertFalse(producers, "attestation producer in an unguarded job")
                continue
            self.assertIs(job.get("continue-on-error", False), False)
            previous = -1
            covered = set()
            for name in boundaries[job_name]:
                positions = [i for i, step in enumerate(steps) if step.get("name") == name]
                self.assertEqual(len(positions), 1, f"expected one {name} boundary")
                position = positions[0]
                self.assertGreater(position, previous, "reordered completion boundaries")
                group = [i for i in producers if previous < i < position]
                self.assertTrue(group, "empty completion boundary")
                expected = []
                for i in group:
                    producer = steps[i]
                    self.assertIn("id", producer, "producer needs an ID")
                    self.assertIs(producer.get("continue-on-error"), True)
                    action = str(producer["uses"]).partition("@")[0].lower()
                    self.assertIn(action, ("actions/attest-build-provenance", "actions/attest-sbom"),
                                  "unsupported attestation action")
                    self._assert_action_pin(producer, action)
                    self.assertEqual(producer.get("env", {}).get("NODE_OPTIONS"), "",
                                     "producer must explicitly clear Node startup options")
                    expected.append(producer["id"])
                self.assertTrue(required[name].issubset(expected),
                                "required subject moved or removed from its boundary")
                gate = steps[position]
                self.assertIs(gate.get("continue-on-error", False), False)
                # Step settings override job defaults, which override workflow
                # defaults. A custom shell can ignore even a failing run body.
                workflow_shell = parsed.get("defaults", {}).get("run", {}).get("shell")
                job_shell = job.get("defaults", {}).get("run", {}).get("shell", workflow_shell)
                shell = gate.get("shell", job_shell)
                if shell is None:
                    self.assertRegex(str(job.get("runs-on", "")), r"^ubuntu-(latest|[0-9]+\.[0-9]+)(-arm)?$",
                                     "implicit gate shell requires an Ubuntu runner")
                else:
                    self.assertIn(shell, ("bash", "sh"), "completion gate must use bash or sh")
                # Step-level empty values override both YAML inheritance and
                # environment file updates from earlier steps at runtime.
                for variable in ("BASH_ENV", "ENV"):
                    self.assertEqual(gate.get("env", {}).get(variable), "",
                                     "completion gate must explicitly clear shell startup hooks")
                condition = " ".join(gate.get("if", "").split())
                if condition.startswith("${{") and condition.endswith("}}"):
                    condition = condition[3:-2].strip()
                # Accept only this small grammar, never evaluate GitHub expressions.
                match = re.fullmatch(r"\s*always\(\s*\)\s*&&\s*(.*?)\s*", condition)
                self.assertIsNotNone(match, "completion gate must always run")
                terms = match.group(1)
                if terms.startswith("(") and terms.endswith(")"):
                    terms = terms[1:-1]
                elif "||" in terms:
                    self.fail("OR outcomes must be grouped after always()")
                found = []
                for term in terms.split("||"):
                    outcome = re.fullmatch(
                        r"\s*steps\.([A-Za-z_][A-Za-z0-9_-]*)\.outcome\s*!=\s*'success'\s*", term)
                    self.assertIsNotNone(outcome, "only non-success outcomes may select the gate")
                    found.append(outcome.group(1))
                self.assertCountEqual(found, expected, "gate must cover exactly its producers")
                self._assert_attestation_gate_body(gate)
                covered.update(group)
                previous = position
            self.assertEqual(covered, set(producers), "producer after final completion gate")
        self._assert_required_attestation_subjects(parsed)

    def _assert_required_attestation_subjects(self, parsed: dict) -> None:
        # Independent expected subjects prevent discovery shrinking on deletion.
        expected = {
            "attest-binaries": {"subject-path": "dist/pipelock_*.tar.gz"},
            "attest-checksums": {"subject-path": "dist/checksums.txt"},
            "attest-sbom": {"subject-path": "dist/pipelock_*.tar.gz", "sbom-path": "sbom.cdx.json"},
            "attest-release-images": {"subject-path": "dist/release-images.json"},
            "attest-helm-chart": {
                "subject-name": f"{CHART_NAMESPACE_EXPR}/charts/pipelock",
                "subject-digest": "${{ needs.release-promote.outputs.chart_digest }}",
            },
        }
        for name, repository_name in PLATFORM_ARTIFACTS.items():
            repository = f"{BUILD_NAMESPACE_EXPR}/{repository_name}"
            for suffix, output in [("container", "index"), ("amd64", "amd64"), ("arm64", "arm64")]:
                identifier = f"attest-{ATTESTATION_NAMES[name]}-{suffix}"
                inputs = {
                    "subject-name": repository,
                    "subject-digest": "${{ steps.platform-digests.outputs." + f"{name}_{output}" + " }}",
                    "push-to-registry": True,
                }
                expected[identifier] = inputs
                if suffix != "container":
                    expected[identifier + "-sbom"] = {
                        **inputs,
                        "sbom-path": f"sbom-{repository_name}-linux-{suffix}.cdx.json",
                    }
        for identifier, inputs in expected.items():
            # GitHub's steps context belongs to one job; another job may reuse
            # an ID without replacing this producer or its outcome.
            job_name = "release-attest-chart" if identifier == "attest-helm-chart" else "release-build"
            steps = {step["id"]: step for step in parsed["jobs"][job_name]["steps"] if "id" in step}
            self.assertIn(identifier, steps, "required attestation subject removed")
            step = steps[identifier]
            # The action identity and SHA pinning are fixed; the pinned commit
            # is not, so a routine dependency bump of the action stays green.
            action = "actions/attest-sbom" if "sbom-path" in inputs else "actions/attest-build-provenance"
            self._assert_action_pin(step, action)
            self.assertEqual(step.get("with"), inputs)

    def _assert_action_pin(self, step: dict, action: str) -> None:
        name, _, ref = str(step.get("uses", "")).partition("@")
        self.assertEqual(name.lower(), action)
        self.assertRegex(ref, r"^[0-9a-fA-F]{40}$", "action must be pinned to a commit SHA")

    def test_every_attestation_dependency_is_fail_closed(self) -> None:
        self._assert_attestation_contract(yaml.load(self.workflow, Loader=WorkflowLoader))

    def test_attestation_contract_rejects_duplicate_workflow_keys(self) -> None:
        original = self.workflow
        self.test_every_attestation_dependency_is_fail_closed()
        for key, before, after in (
            ("continue-on-error", "        continue-on-error: true\n",
             "        continue-on-error: false\n        continue-on-error: true\n"),
            ("NODE_OPTIONS", "          NODE_OPTIONS: ''\n",
             "          NODE_OPTIONS: startup.js\n          NODE_OPTIONS: ''\n"),
            ("env", "        env:\n          NODE_OPTIONS: ''\n",
             "        env: {NODE_OPTIONS: startup.js}\n        env:\n          NODE_OPTIONS: ''\n"),
        ):
            with self.subTest(key=key):
                self.assertIn(before, original)
                try:
                    self.workflow = original.replace(before, after, 1)
                    with self.assertRaisesRegex(ValueError, f"duplicate YAML key: {key}$"):
                        self.test_every_attestation_dependency_is_fail_closed()
                finally:
                    self.workflow = original

    def _assert_attestation_gate_body(self, gate: dict) -> None:
        # The condition alone proves nothing if the step it guards succeeds:
        # the gate's executable body must end the job with a nonzero exit.
        script = re.sub(r"\\\n", "", gate["run"])
        gate_lines = self._executable_lines(script)
        self.assertEqual(gate_lines[-1], "exit 1")
        # No path through the gate may leave successfully. Every `exit`
        # anywhere in a line (after `&&`, `;`, inside `if ... fi`) must carry
        # a literal nonzero status: `exit 0`, a bare `exit` and a computed
        # status such as `exit "$?"` can all return success. Quotes and
        # backslashes are dropped first so `'exit' 0` or `\exit 0` is still
        # seen, and the status must be 1-255 because the shell takes it
        # modulo 256 (`exit 256` succeeds). Backslash-continued lines are
        # joined first, as the shell does, so `exi\` + `t 0` is one command.
        # This guards against an accidental edit to the gate, not a
        # determined attempt to hide a successful exit from a regex.
        exit_command = re.compile(r"(?:^|[;&|({\s])exit\b\s*([^\s;&|)}#]*)")
        not_failing = [
            line for line in gate_lines
            for status in exit_command.findall(re.sub(r"['\"\\]", "", line))
            if not (re.fullmatch(r"[1-9][0-9]{0,2}", status) and int(status) <= 255)
        ]
        self.assertFalse(not_failing)

    def test_attestation_contract_joins_gate_continuations_before_final_command_check(self) -> None:
        original = yaml.load(self.workflow, Loader=WorkflowLoader)
        for job_name, gate_name in (
            ("release-build", "Verify attestation"),
            ("release-build", "Verify Kubernetes image digest bundle attestation"),
            ("release-attest-chart", "Verify Helm chart attestation"),
        ):
            with self.subTest(boundary=gate_name):
                parsed = copy.deepcopy(original)
                gate = next(step for step in parsed["jobs"][job_name]["steps"]
                            if step.get("name") == gate_name)
                gate["run"] = "echo failure " + "\\\nexit 1"
                with self.assertRaises(AssertionError):
                    self._assert_attestation_contract(parsed)
                gate["run"] = "echo failure\nexi" + "\\\nt 1"
                self._assert_attestation_contract(parsed)

    def test_attestation_contract_rejects_mutations(self) -> None:
        original = yaml.load(self.workflow, Loader=WorkflowLoader)
        # Mutate actual workflow structure, not a second model of the checker.
        for label in (
            "uncovered producer", "dropped producer", "missing ID", "blank ID",
            "duplicate producer ID", "nonproducer ID collision", "after gate",
            "wrong job", "missing term", "failure only", "missing always",
            "ungrouped OR", "bypass OR", "duplicate term", "gate suppression",
            "job suppression", "producer suppression", "successful body",
            "early successful exit", "subject miswire", "digest miswire", "SBOM miswire",
            "bundle successful body", "chart successful body", "reordered gates",
            "removed action", "dropped producer and term", "bundle missing always",
            "chart job suppression", "chart gate suppression",
            "subject moved with coverage", "mixed-case uncovered producer",
            "wrong action", "unpinned action", "wrapped failure only",
            "wrapped bypass OR", "malformed wrapper",
        ):
            with self.subTest(mutation=label):
                parsed = copy.deepcopy(original)
                job = parsed["jobs"]["release-build"]
                steps = job["steps"]
                producer = next(step for step in steps if step.get("id") == "attest-binaries")
                gate = next(step for step in steps if step.get("name") == "Verify attestation")
                bundle = next(step for step in steps if step.get("name") ==
                              "Verify Kubernetes image digest bundle attestation")
                chart_job = parsed["jobs"]["release-attest-chart"]
                chart_gate = chart_job["steps"][-1]
                extra = {**copy.deepcopy(producer), "id": "attest-extra"}
                if label == "uncovered producer":
                    steps.insert(steps.index(gate), extra)
                elif label in ("dropped producer", "dropped producer and term"):
                    steps.remove(producer)
                    if label.endswith("and term"):
                        gate["if"] = gate["if"].replace("steps.attest-binaries.outcome != 'success' ||", "")
                elif label == "missing ID":
                    del producer["id"]
                elif label == "blank ID":
                    producer["id"] = ""
                elif label == "duplicate producer ID":
                    steps.insert(steps.index(gate), copy.deepcopy(producer))
                elif label == "nonproducer ID collision":
                    steps.insert(0, {"id": producer["id"], "run": "echo duplicate"})
                elif label == "after gate":
                    steps.append(extra)
                elif label == "wrong job":
                    parsed["jobs"]["release-publish"]["steps"].append(extra)
                elif label == "missing term":
                    gate["if"] = gate["if"].replace("steps.attest-binaries.outcome != 'success' ||", "")
                elif label == "failure only":
                    gate["if"] = gate["if"].replace("!= 'success'", "== 'failure'")
                elif label == "missing always":
                    gate["if"] = gate["if"].replace("always() &&", "")
                elif label == "ungrouped OR":
                    gate["if"] = gate["if"].replace("&& (", "&& ").rstrip().removesuffix(")")
                elif label == "bypass OR":
                    gate["if"] += " || true"
                elif label == "duplicate term":
                    gate["if"] = gate["if"].replace("&& (", "&& (steps.attest-binaries.outcome != 'success' ||")
                elif label == "gate suppression":
                    gate["continue-on-error"] = True
                elif label == "job suppression":
                    job["continue-on-error"] = True
                elif label == "producer suppression":
                    producer["continue-on-error"] = False
                elif label == "successful body":
                    gate["run"] = "echo failure\nexit 0"
                elif label == "early successful exit":
                    gate["run"] = "exit 0\nexit 1"
                elif label == "subject miswire":
                    producer["with"]["subject-path"] = "dist/wrong.txt"
                elif label == "digest miswire":
                    next(step for step in steps if step.get("id") == "attest-pipelock-amd64")["with"]["subject-digest"] = "wrong"
                elif label == "SBOM miswire":
                    next(step for step in steps if step.get("id") == "attest-sbom")["with"]["sbom-path"] = "wrong"
                elif label == "bundle successful body":
                    bundle["run"] = "exit 0"
                elif label == "chart successful body":
                    chart_gate["run"] = "exit 0"
                elif label == "reordered gates":
                    steps.remove(bundle)
                    steps.insert(steps.index(gate), bundle)
                elif label == "removed action":
                    producer["uses"] = "actions/checkout@different"
                elif label == "bundle missing always":
                    bundle["if"] = "steps.attest-release-images.outcome != 'success'"
                elif label == "chart job suppression":
                    chart_job["continue-on-error"] = True
                elif label == "subject moved with coverage":
                    steps.remove(producer)
                    steps.insert(steps.index(bundle), producer)
                    gate["if"] = gate["if"].replace("steps.attest-binaries.outcome != 'success' ||", "")
                    bundle["if"] = "always() && (steps.attest-release-images.outcome != 'success' || steps.attest-binaries.outcome != 'success')"
                elif label == "chart gate suppression":
                    chart_gate["continue-on-error"] = True
                elif label == "mixed-case uncovered producer":
                    extra["uses"] = extra["uses"].replace("actions/attest", "Actions/Attest")
                    steps.insert(steps.index(gate), extra)
                elif label == "wrong action":
                    producer["uses"] = next(
                        step for step in steps if step.get("id") == "attest-sbom")["uses"]
                elif label == "unpinned action":
                    producer["uses"] = "actions/attest-build-provenance@v4"
                elif label == "wrapped failure only":
                    gate["if"] = "${{ " + gate["if"].replace("!= 'success'", "== 'failure'") + " }}"
                elif label == "wrapped bypass OR":
                    gate["if"] = "${{ " + gate["if"] + " || true }}"
                elif label == "malformed wrapper":
                    gate["if"] = "${{ " + gate["if"] + " }"
                with self.assertRaises(AssertionError):
                    self._assert_attestation_contract(parsed)

    def test_attestation_contract_accepts_ids_reused_by_another_job(self) -> None:
        parsed = yaml.load(self.workflow, Loader=WorkflowLoader)
        parsed["jobs"]["release-publish"]["steps"].append({
            "id": "attest-binaries", "run": "echo unrelated step",
        })
        self._assert_attestation_contract(parsed)

    def test_attestation_contract_checks_effective_gate_shell(self) -> None:
        original = yaml.load(self.workflow, Loader=WorkflowLoader)
        for job_name, gate_name in (
            ("release-build", "Verify attestation"),
            ("release-build", "Verify Kubernetes image digest bundle attestation"),
            ("release-attest-chart", "Verify Helm chart attestation"),
        ):
            for scope in ("step", "job", "workflow"):
                for shell in ("bash", "sh", "true {0}"):
                    with self.subTest(boundary=gate_name, scope=scope, shell=shell):
                        parsed = copy.deepcopy(original)
                        job = parsed["jobs"][job_name]
                        gate = next(step for step in job["steps"] if step.get("name") == gate_name)
                        if scope == "step":
                            gate["shell"] = shell
                        else:
                            owner = job if scope == "job" else parsed
                            owner["defaults"] = {"run": {"shell": shell}}
                        if shell == "true {0}":
                            with self.assertRaisesRegex(AssertionError, "must use bash or sh"):
                                self._assert_attestation_contract(parsed)
                        else:
                            self._assert_attestation_contract(parsed)
        parsed = copy.deepcopy(original)
        parsed["jobs"]["release-build"]["runs-on"] = "windows-latest"
        with self.assertRaisesRegex(AssertionError, "implicit gate shell"):
            self._assert_attestation_contract(parsed)

    def test_attestation_gate_shell_overrides_follow_workflow_precedence(self) -> None:
        parsed = yaml.load(self.workflow, Loader=WorkflowLoader)
        parsed["defaults"] = {"run": {"shell": "true {0}"}}
        for job in parsed["jobs"].values():
            job["defaults"] = {"run": {"shell": "bash"}}
        self._assert_attestation_contract(parsed)
        for job in parsed["jobs"].values():
            job["defaults"] = {"run": {"shell": "true {0}"}}
            for step in job.get("steps", []):
                if step.get("name", "").startswith("Verify"):
                    step["shell"] = "sh"
        self._assert_attestation_contract(parsed)

    def test_attestation_contract_checks_effective_gate_environment(self) -> None:
        original = yaml.load(self.workflow, Loader=WorkflowLoader)
        for job_name, gate_name in (
            ("release-build", "Verify attestation"),
            ("release-build", "Verify Kubernetes image digest bundle attestation"),
            ("release-attest-chart", "Verify Helm chart attestation"),
        ):
            for scope in ("step", "job", "workflow"):
                for variable in ("BASH_ENV", "ENV"):
                    for value in ("startup.sh", "${{ github.workspace }}/startup.sh", ""):
                        with self.subTest(boundary=gate_name, scope=scope,
                                          variable=variable, value=value):
                            parsed = copy.deepcopy(original)
                            job = parsed["jobs"][job_name]
                            gate = next(step for step in job["steps"] if step.get("name") == gate_name)
                            owner = gate if scope == "step" else job if scope == "job" else parsed
                            owner.setdefault("env", {})[variable] = value
                            if scope == "step" and value:
                                with self.assertRaisesRegex(AssertionError, "shell startup hooks"):
                                    self._assert_attestation_contract(parsed)
                            else:
                                self._assert_attestation_contract(parsed)

    def test_attestation_contract_requires_step_runtime_environment_overrides(self) -> None:
        original = yaml.load(self.workflow, Loader=WorkflowLoader)
        for job_name, job in original["jobs"].items():
            for index, step in enumerate(job.get("steps", [])):
                if str(step.get("uses", "")).lower().startswith("actions/attest"):
                    variables = ("NODE_OPTIONS",)
                elif step.get("name") in (
                    "Verify attestation", "Verify Kubernetes image digest bundle attestation",
                    "Verify Helm chart attestation",
                ):
                    variables = ("BASH_ENV", "ENV")
                else:
                    continue
                for variable in variables:
                    for value in (None, "startup.sh", "${{ env.STARTUP_OPTIONS }}"):
                        with self.subTest(job=job_name, step=step.get("id", step.get("name")),
                                          variable=variable, value=value):
                            parsed = copy.deepcopy(original)
                            env = parsed["jobs"][job_name]["steps"][index]["env"]
                            if value is None:
                                del env[variable]
                                # A default cannot replace the runtime override.
                                parsed.setdefault("env", {})[variable] = ""
                            else:
                                env[variable] = value
                            with self.assertRaisesRegex(AssertionError, "explicitly clear"):
                                self._assert_attestation_contract(parsed)
        parsed = copy.deepcopy(original)
        parsed.setdefault("env", {})["NODE_OPTIONS"] = "--require ./startup.cjs"
        for job in parsed["jobs"].values():
            job.setdefault("env", {})["NODE_OPTIONS"] = "--require ./startup.cjs"
        parsed["jobs"]["release-build"]["steps"].insert(0, {
            "run": 'echo BASH_ENV=startup.sh >> "$GITHUB_ENV"',
        })
        self._assert_attestation_contract(parsed)

    def test_attestation_gate_environment_overrides_follow_workflow_precedence(self) -> None:
        parsed = yaml.load(self.workflow, Loader=WorkflowLoader)
        parsed.setdefault("env", {}).update({"BASH_ENV": "startup.sh", "ENV": "startup.sh"})
        for job in parsed["jobs"].values():
            job.setdefault("env", {}).update({"BASH_ENV": "", "ENV": ""})
        self._assert_attestation_contract(parsed)
        for job in parsed["jobs"].values():
            job["env"].update({"BASH_ENV": "startup.sh", "ENV": "startup.sh"})
            for step in job.get("steps", []):
                if step.get("name", "").startswith("Verify"):
                    step.setdefault("env", {}).update({"BASH_ENV": "", "ENV": ""})
        self._assert_attestation_contract(parsed)
        parsed = yaml.load(self.workflow, Loader=WorkflowLoader)
        parsed.setdefault("env", {})["RELEASE_LABEL"] = "v1.2.3"
        self._assert_attestation_contract(parsed)

    def test_attestation_contract_accepts_action_pin_bumps(self) -> None:
        parsed = yaml.load(self.workflow, Loader=WorkflowLoader)
        for job in parsed["jobs"].values():
            for step in job.get("steps", []):
                action, _, _ = str(step.get("uses", "")).partition("@")
                if action.startswith("actions/attest"):
                    step["uses"] = f"{action}@{'0' * 40}"
        self._assert_attestation_contract(parsed)

    def test_attestation_contract_accepts_expression_wrappers_and_action_case(self) -> None:
        parsed = yaml.load(self.workflow, Loader=WorkflowLoader)
        for job in parsed["jobs"].values():
            for step in job.get("steps", []):
                if str(step.get("uses", "")).startswith("actions/attest"):
                    step["uses"] = step["uses"].upper()
                if step.get("name", "").startswith("Verify") and "always() &&" in step.get("if", ""):
                    step["if"] = "${{ " + step["if"].strip() + " }}"
        self._assert_attestation_contract(parsed)

    def test_action_pins_accept_updates_and_reject_floating_or_wrong_actions(self) -> None:
        for action in ("actions/attest-build-provenance", "actions/attest-sbom", "docker/login-action"):
            with self.subTest(action=action):
                self._assert_action_pin({"uses": f"{action}@{'a' * 40}"}, action)
                for uses in (f"{action}@v4", f"{action}@{'a' * 39}", f"actions/checkout@{'a' * 40}"):
                    with self.subTest(uses=uses), self.assertRaises(AssertionError):
                        self._assert_action_pin({"uses": uses}, action)

    def test_attestation_contract_accepts_added_covered_producers(self) -> None:
        original = yaml.load(self.workflow, Loader=WorkflowLoader)
        for job_name, gate_name in (
            ("release-build", "Verify attestation"),
            ("release-build", "Verify Kubernetes image digest bundle attestation"),
            ("release-attest-chart", "Verify Helm chart attestation"),
        ):
            with self.subTest(boundary=gate_name):
                parsed = copy.deepcopy(original)
                steps = parsed["jobs"][job_name]["steps"]
                gate = next(step for step in steps if step.get("name") == gate_name)
                producer = {
                    "id": "attest-extra", "uses": f"actions/attest-build-provenance@{'b' * 40}",
                    "env": {"NODE_OPTIONS": ""},
                    "continue-on-error": True, "with": {"subject-path": "dist/extra.txt"},
                }
                steps.insert(steps.index(gate), producer)
                outcomes = gate["if"].split("&&", 1)[1].strip().strip("()")
                gate["if"] = "always() && (" + outcomes + " || steps.attest-extra.outcome != 'success')"
                for action in ("actions/attest-build-provenance", "actions/attest-sbom"):
                    with self.subTest(supported_action=action):
                        producer["uses"] = f"{action}@{'b' * 40}"
                        self._assert_attestation_contract(parsed)
                for action in ("actions/attest-unsupported", "actions/attestation",
                               "actions/attest-build-provenance/extra"):
                    with self.subTest(unsupported_action=action):
                        producer["uses"] = f"{action}@{'b' * 40}"
                        with self.assertRaisesRegex(AssertionError, "unsupported attestation action"):
                            self._assert_attestation_contract(parsed)
                for ref in ("v4", "future", "b" * 39, ""):
                    with self.subTest(unpinned_ref=ref):
                        producer["uses"] = "actions/attest-build-provenance" + (f"@{ref}" if ref else "")
                        with self.assertRaisesRegex(AssertionError, "pinned to a commit SHA"):
                            self._assert_attestation_contract(parsed)

    def test_attestation_contract_accepts_whitespace_and_term_reordering(self) -> None:
        parsed = yaml.load(self.workflow, Loader=WorkflowLoader)
        for job in parsed["jobs"].values():
            for gate in job.get("steps", []):
                if gate.get("name", "").startswith("Verify") and "always() &&" in gate.get("if", ""):
                    outcomes = gate["if"].split("&&", 1)[1].strip().strip("()")
                    terms = outcomes.split("||")
                    gate["if"] = "  always( )  && (\n" + " ||\n".join(reversed(terms)) + "\n) "
        self._assert_attestation_contract(parsed)

    def test_verified_staging_indexes_promote_only_in_protected_job(self) -> None:
        resolution = self.workflow.index("- name: Resolve release image platform digests")
        proof_gate = self.workflow.index("- name: Verify attestation")
        chart_preflight = self.workflow.index("- name: Package Helm chart")
        bundle = self.workflow.index("- name: Build Kubernetes image digest bundle")
        promotion = self.workflow.index("- name: Promote verified image manifests")
        self.assertLess(resolution, proof_gate)
        self.assertLess(proof_gate, chart_preflight)
        self.assertLess(chart_preflight, bundle)
        self.assertLess(bundle, promotion)
        self.assertIn('crane copy --no-clobber "${repository}@${index_digest}"', self.workflow)
        self.assertIn('crane copy --no-clobber "${repository}@${digest}" "$target"', self.workflow)
        runs = self._job_runs("release-promote")
        image_promotion = dict(runs)["Promote verified image manifests"]
        publish_job_runs = self._job_runs("release-publish")
        # Promotion runs while the release is still a draft, so it never touches :latest.
        self.assertFalse(
            any(":latest" in line for line in self._executable_lines(image_promotion))
        )
        for job_name in load_workflow(WORKFLOW)["jobs"]:
            for _, script in self._job_runs(job_name):
                if any(":latest" in line for line in self._executable_lines(script)):
                    self.assertEqual(job_name, "release-point-latest")
        self.assertNotIn("printf '%s\\n%s\\n' \"$tags\" \"$version\"", image_promotion)
        floating_steps = [
            script
            for name, script in publish_job_runs
            if name == "Update floating major tag for GitHub Action"
        ]
        self.assertEqual(len(floating_steps), 1, "expected exactly one floating-tag step")
        floating_lines = self._executable_lines(floating_steps[0])
        self.assertEqual(
            floating_lines,
            ['scripts/release-floating-tag.sh --apply --repo "$GITHUB_REPOSITORY" "$TAG_NAME"'],
        )
        helper_lines = self._executable_lines(
            (ROOT / "scripts/release-floating-tag.sh").read_text(encoding="utf-8")
        )
        self.assertFalse(any("git tag --list" in line for line in helper_lines))
        self.assertFalse(any("--transport" in line for line in helper_lines))
        self.assertFalse(any("git/refs/tags/v" in line for line in helper_lines))
        self.assertTrue(
            any('release-is-newest.sh" "$tag" --same-major' in line for line in helper_lines)
        )
        self.assertTrue(
            any('git ls-remote "$remote" "refs/tags/v${major}"' in line for line in helper_lines)
        )
        push_lines = [line for line in helper_lines if line.startswith("git ") and " push " in line]
        self.assertEqual(
            push_lines,
            ['git -c push.followTags=false push --no-follow-tags "$remote" "${floating_oid}:${floating_ref}" --force-with-lease="${floating_ref}:${initial_alias_oid}"'],
        )

        digest_vars = {
            "pipelock": "PIPELOCK_INDEX_DIGEST",
            "pipelock_init": "PIPELOCK_INIT_INDEX_DIGEST",
            "license_service": "LICENSE_SERVICE_INDEX_DIGEST",
        }
        for name, repository_name in PLATFORM_ARTIFACTS.items():
            repository = f'"{WORKFLOW_NAMESPACE}/{repository_name}"'
            self.assertIn(
                f'promote_image {repository} "${digest_vars[name]}"',
                self.workflow,
            )
            for arch in ("amd64", "arm64"):
                self.assertIn(
                    f'promote_platform_image {repository} "${name.upper()}_{arch.upper()}_DIGEST" {arch}',
                    self.workflow,
                )

    def _job_runs(self, job_name: str) -> list[tuple[str, str]]:
        """Return (step name, run script) for every step of one workflow job.

        Reading the parsed workflow rather than its text is the point. A string
        search is satisfied by a comment or an echo that merely mentions a
        command, and it cannot tell which step a command belongs to.
        """
        parsed = load_workflow(WORKFLOW)
        # A job that calls a reusable workflow has no steps of its own.
        steps = parsed["jobs"][job_name].get("steps", [])
        return [
            (step.get("name", ""), step["run"])
            for step in steps
            if isinstance(step, dict) and isinstance(step.get("run"), str)
        ]

    @staticmethod
    def _executable_lines(script: str) -> list[str]:
        """Return the lines of a run script that actually execute.

        Comments do not run, so a check that accepts them proves nothing about
        what the step does.
        """
        lines = []
        for raw in script.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            lines.append(line)
        return lines

    def test_every_draft_binding_has_the_release_keyring(self) -> None:
        # release-bind-draft.sh verifies the signed release.json, and the
        # verifier refuses an empty keyring, so every call site needs it.
        parsed = load_workflow(WORKFLOW)
        sites = 0
        for job in parsed["jobs"].values():
            for step in job.get("steps", []):
                if "release-bind-draft.sh" in str(step.get("run", "")):
                    sites += 1
                    self.assertEqual(
                        (step.get("env") or {}).get("RELEASE_KEYRING_HEX"),
                        "${{ secrets.RELEASE_KEYRING_HEX }}",
                        step.get("name"),
                    )
                    # The draft must still offer the archive the receipt check ran.
                    self.assertEqual(
                        (step.get("env") or {}).get("RECEIPT_ARCHIVE_SHA256"),
                        "${{ needs.release-receipt-check.outputs.archive_sha256 }}",
                        step.get("name"),
                    )
                    self.assertIn("release-receipt-check", job["needs"])
        self.assertEqual(sites, 2)

    @staticmethod
    def _stub_releases(work: Path, public) -> str:
        """Install the real newest-release script beside a listing of public releases; return a gh stub case for it.
        None makes the listing fail, and a string is served as it is."""
        import shutil
        (work / "scripts").mkdir(exist_ok=True)
        shutil.copy(ROOT / "scripts/release-is-newest.sh", work / "scripts")
        pages = public if isinstance(public, str) else "".join(
            json.dumps([{"tag_name": t, "draft": False, "prerelease": "-" in t}]) for t in public or ()) or "[]"
        (work / "releases.json").write_text(pages)
        fail = "exit 1" if public is None else f"cat '{work}/releases.json'"
        return f'"api --paginate repos/o/r/releases?per_page=100") {fail};;'

    def test_newest_release_is_judged_by_public_stable_releases(self) -> None:
        import tempfile

        def newest(tag, listing, *option):
            with tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                case = self._stub_releases(work, listing)
                (work / "gh").write_text(f'#!/bin/bash\ncase "$*" in {case} *) exit 3;; esac\n')
                (work / "gh").chmod(0o755)
                env = dict(os.environ, PATH=f"{work}:{os.environ['PATH']}", GITHUB_REPOSITORY="o/r")
                res = subprocess.run(["bash", str(work / "scripts/release-is-newest.sh"), tag, *option], env=env, capture_output=True, text=True)
                return res.returncode, res.stdout.strip()

        untagged = json.dumps([{"tag_name": t, "draft": True, "prerelease": False} for t in ("", None)] + [{"tag_name": "v3.9.0", "draft": False, "prerelease": False}])
        draft = json.dumps([{"tag_name": "v3.10.0", "draft": True, "prerelease": False}, {"tag_name": "v3.11.0", "draft": False, "prerelease": True}])
        for tag, listing, want in (
            ("v3.9.1", ("v3.9.0", "v3.8.0"), "true"), ("v3.9.0", ("v3.9.0",), "true"), ("v3.10.0", ("v3.9.9",), "true"),
            ("v3.9.1", ("v3.10.0", "v3.9.0"), "false"), ("v3.9.1", ("v3.9.0", "v4.0.0"), "false"),
            ("v3.9.1", (), "true"),                    # the first release
            ("v3.9.1", draft, "true"),                 # a newer release that never went public
            ("v3.9.1", untagged, "true"),              # an unfinished draft without a tag stops nothing
            ("v3.9.1", ("v4.0.0-rc.1", "verifier-v9.0.0", "v3"), "true"),
            ("v4.0.0-rc.1", ("v3.9.0",), "false"), ("v3", (), "false"), ("main", (), "false"),
        ):
            self.assertEqual(newest(tag, listing), (0, want), (tag, listing))
        # The Action's v3 tag follows its own line, even once v4 exists.
        self.assertEqual(newest("v3.9.1", ("v3.9.0", "v4.0.0", "v30.0.0"), "--same-major"), (0, "true"))
        self.assertEqual(newest("v3.9.1", ("v3.10.0", "v4.0.0"), "--same-major"), (0, "false"))
        self.assertNotEqual(newest("v3.9.1", (), "--other")[0], 0)
        for listing in (None, "", "not json", '{"message": "Bad credentials"}', '{"error": {"message": "unavailable"}}', "[{}]{}", '[{"tag_name": "v3.10.0"}]', '[{"draft": false, "prerelease": false}]', '[{"tag_name": 310, "draft": false, "prerelease": false}]', '[{"tag_name": "", "draft": false, "prerelease": false}]',
                        '[{"tag_name": "v3.10.0", "draft": null, "prerelease": false}]', '[{"tag_name": "v3.10.0", "draft": false, "prerelease": "no"}]'):
            code, out = newest("v3.9.1", listing)
            self.assertNotEqual(code, 0, listing)
            self.assertEqual(out, "", listing)

    def test_container_latest_moves_last_and_only_to_a_public_newest_release(self) -> None:
        """Run the real step against stub gh and crane."""
        import tempfile
        job = load_workflow(WORKFLOW)["jobs"]["release-point-latest"]
        self.assertEqual(job["needs"], ["release-build", "release-publish"])
        # Only the verified publish step's own output starts it, whatever happened to the other pointers.
        self.assertEqual(job["if"], "${{ !cancelled() && needs.release-publish.outputs.published == 'true' }}")
        publish = load_workflow(WORKFLOW)["jobs"]["release-publish"]
        self.assertEqual(publish["outputs"], {k: "${{ steps.publish.outputs." + k + " }}" for k in ("published", "release_id")})
        steps = {s["name"]: s for s in publish["steps"] if "name" in s}
        self.assertEqual(steps["Reverify the release manifest signature and publish"]["id"], "publish")
        self.assertEqual([s["name"] for s in publish["steps"] if s.get("id") == "publish"], ["Reverify the release manifest signature and publish"])
        self.assertEqual(steps["Update floating major tag for GitHub Action"]["if"],
                         "${{ !cancelled() && steps.publish.outputs.published == 'true' }}")
        self.assertEqual(steps["Verify post-publish pointers"]["if"],
                         "${{ !cancelled() && steps.publish.outputs.published == 'true' }}")
        self.assertEqual(
            [s["name"] for s in publish["steps"] if "if" in s],
            ["Update floating major tag for GitHub Action", "Verify post-publish pointers"],
        )
        self.assertFalse(any("continue-on-error" in s for s in publish["steps"]))
        self.assertEqual(job["permissions"], {"contents": "read", "packages": "write"})
        login_steps = [s for s in job["steps"] if str(s.get("uses", "")).startswith("docker/login-action@")]
        self.assertEqual(len(login_steps), 1)
        self._assert_action_pin(login_steps[0], "docker/login-action")
        self.assertEqual(login_steps[0]["with"]["registry"], "ghcr.io")
        move_step = next(s for s in job["steps"] if s.get("name") == "Move container latest tags")
        self.assertEqual((move_step.get("env") or {}).get("GH_TOKEN"), "${{ github.token }}")
        self.assertEqual(move_step["env"]["RELEASE_ID"], "${{ needs.release-publish.outputs.release_id }}")
        script = move_step["run"]
        digest = {"pipelock": "sha256:" + "1" * 64, "pipelock-init": "sha256:" + "2" * 64, "pipelock-license-service": "sha256:" + "3" * 64}

        def move(tag="v9.9.9", public="v9.9.9 false false", release_id="101", tags=("v9.9.8", "v9.9.9"), version_ok=True,
                 initial_latest=None, image_namespace="ghcr.io/x", pipelock_digest=None):
            with tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                for name, d in digest.items():
                    (work / f"{name}:{tag[1:]}").write_text(d if version_ok else "sha256:other")
                    init = "sha256:old" if initial_latest is None else initial_latest.get(name)
                    if init is not None:
                        (work / f"{name}:latest").write_text(init)
                    (work / f"{name}@{d}").write_text(d)
                stubs = {
                    "gh": f'case "$*" in {self._stub_releases(work, tags)} "api repos/o/r/releases/101 "*|"api repos/o/r/releases/latest "*|"api repos/o/r/releases/tags/"*) [ "{public}" = missing ] && exit 1; echo "{public}";; *) exit 3;; esac',
                    "crane": 'f() { echo "$WORK/${1#ghcr.io/x/}"; }\ncase "$1" in digest) cat "$(f "$2")";; copy) echo "copy $2 $3" >> "$WORK/copies"; cp "$(f "$2")" "$(f "$3")";; esac',
                }
                (work / "bin").mkdir()
                for name, body in stubs.items():
                    (work / "bin" / name).write_text("#!/bin/bash\n" + body + "\n")
                    (work / "bin" / name).chmod(0o755)
                env = dict(os.environ, PATH=f"{work / 'bin'}:{os.environ['PATH']}", WORK=str(work), TAG=tag, RELEASE_ID=release_id, GITHUB_REPOSITORY="o/r",
                           IMAGE_NAMESPACE=image_namespace,
                           PIPELOCK_INDEX_DIGEST=digest["pipelock"] if pipelock_digest is None else pipelock_digest,
                           PIPELOCK_INIT_INDEX_DIGEST=digest["pipelock-init"], LICENSE_SERVICE_INDEX_DIGEST=digest["pipelock-license-service"])
                res = subprocess.run(["bash", "-c", script], cwd=work, env=env, capture_output=True, text=True)
                latest = [(work / f"{name}:latest").read_text() if (work / f"{name}:latest").exists() else None for name in digest]
                copies = (work / "copies").read_text().splitlines() if (work / "copies").exists() else []
                return res.returncode, latest, copies, res.stdout + res.stderr

        old = ["sha256:old"] * 3
        self.assertEqual(move()[:2], (0, list(digest.values())))
        # First release in a repository: :latest does not exist yet.
        self.assertEqual(move(initial_latest={})[:2], (0, list(digest.values())))
        # Idempotent rerun: :latest already matches all digests, so crane copy is skipped.
        self.assertEqual(move(initial_latest=digest)[:3], (0, list(digest.values()), []))
        # Partial-failure rerun: first image already moved, remaining two finish.
        code, latest, copies, _ = move(initial_latest={"pipelock": digest["pipelock"], "pipelock-init": "sha256:old", "pipelock-license-service": "sha256:old"})
        self.assertEqual((code, latest, len(copies)), (0, list(digest.values()), 2))
        self.assertEqual(move(tags=("v9.9.9", "v9.10.0"))[:2], (0, old))   # an older patch
        self.assertEqual(move(tag="v9.9.9-rc.1")[:2], (0, old))
        for kw in ({"public": "v9.9.9 true false"}, {"public": "v9.9.9 false true"}, {"public": "v9.9.8 false false"}, {"public": "missing"},
                   {"release_id": ""}, {"release_id": "tags/v9.9.9"}, {"release_id": "latest"}, {"tags": None}, {"version_ok": False},
                   {"image_namespace": ""}, {"image_namespace": "ghcr.io/Bad/Path"}, {"pipelock_digest": ""}):
            code, latest, _, output = move(**kw)
            self.assertNotEqual(code, 0, kw)
            self.assertEqual(latest, old, kw)
            if kw == {"pipelock_digest": ""}:
                self.assertIn("invalid index digest", output)
            if "image_namespace" in kw:
                self.assertIn("IMAGE_NAMESPACE is not a registry namespace", output)

    def test_homebrew_step_handles_prereleases_first_release_and_reruns(self) -> None:
        """Run the real Publish Homebrew formula step against a stub gh."""
        import base64
        import tempfile
        publish_steps = load_workflow(WORKFLOW)["jobs"]["release-publish"]["steps"]
        brew_step = next(s for s in publish_steps if s.get("name") == "Publish Homebrew formula")
        self.assertEqual((brew_step.get("env") or {}).get("GH_TOKEN"), "${{ secrets.HOMEBREW_TAP_TOKEN }}")
        self.assertEqual((brew_step.get("env") or {}).get("RELEASE_READ_TOKEN"), "${{ github.token }}")
        script = brew_step["run"]

        def run_brew(tag="v9.9.9", tags=("v9.9.8", "v9.9.9"), tap_state="existing_old"):
            with tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                (work / "dist/homebrew/Formula").mkdir(parents=True)
                formula_text = f'class Pipelock < Formula\n  version "{tag[1:]}"\nend\n'
                (work / "dist/homebrew/Formula/pipelock.rb").write_text(formula_text)
                existing_b64 = base64.b64encode(
                    (formula_text if tap_state == "matching" else "old formula\n").encode()
                ).decode()
                (work / "existing.json").write_text(
                    '{"sha":"deadbeef","content":"' + existing_b64 + '\\n"}\n'
                )
                gh_stub = f"""#!/bin/bash
[ "$2" = --paginate ] || echo "gh $*" >> "$WORK/log"
case "$*" in
  "api --paginate repos/o/r/releases?per_page=100")
    [ "${{GH_TOKEN:-}}" = "release-token" ] || {{ echo "wrong token for releases: ${{GH_TOKEN:-}}" >&2; exit 4; }}
    {"exit 1" if tags is None else f"cat '{work}/releases.json'"}
    ;;
  "api repos/luckyPipewrench/homebrew-tap/contents/Formula/pipelock.rb?ref=main")
    [ "${{GH_TOKEN:-}}" = "tap-token" ] || {{ echo "wrong token for tap read: ${{GH_TOKEN:-}}" >&2; exit 4; }}
    case "{tap_state}" in
      404) echo "gh: Not Found (HTTP 404)" >&2; exit 1;;
      500) echo "gh: Server Error (HTTP 500)" >&2; exit 1;;
      *) cat "$WORK/existing.json";;
    esac
    ;;
  "api --method PUT repos/luckyPipewrench/homebrew-tap/contents/Formula/pipelock.rb"*)
    [ "${{GH_TOKEN:-}}" = "tap-token" ] || {{ echo "wrong token for tap write: ${{GH_TOKEN:-}}" >&2; exit 4; }}
    echo "{{}}"
    ;;
  *) exit 3;;
esac
"""
                self._stub_releases(work, tags)
                (work / "bin").mkdir()
                (work / "bin/gh").write_text(gh_stub)
                (work / "bin/gh").chmod(0o755)
                env = dict(os.environ, PATH=f"{work / 'bin'}:{os.environ['PATH']}", WORK=str(work),
                           RUNNER_TEMP=str(work), TAG_NAME=tag, GITHUB_REPOSITORY="o/r",
                           GH_TOKEN="tap-token", RELEASE_READ_TOKEN="release-token")
                res = subprocess.run(["bash", "-c", script], cwd=work, env=env, capture_output=True, text=True)
                log = (work / "log").read_text() if (work / "log").exists() else ""
                return res.returncode, log, res.stdout + res.stderr

        # First release in a repository when it is a prerelease: succeeds cleanly without touching Homebrew.
        code, log, _ = run_brew(tag="v0.1.0-rc.1", tags=("v0.1.0-rc.1",))
        self.assertEqual((code, log), (0, ""))
        # Older patch: succeeds cleanly without touching Homebrew.
        code, log, _ = run_brew(tag="v9.9.8", tags=("v9.9.8", "v9.9.9"))
        self.assertEqual((code, log), (0, ""))
        # An unreadable release listing: fails closed.
        code, log, _ = run_brew(tag="v9.9.9", tags=None)
        self.assertNotEqual(code, 0)
        self.assertEqual(log, "")
        # First stable release (tap formula missing / 404): creates Formula/pipelock.rb.
        code, log, _ = run_brew(tap_state="404")
        self.assertEqual(code, 0)
        self.assertIn("message=Add Pipelock v9.9.9", log)
        # Normal update: PUTs with existing sha.
        code, log, _ = run_brew(tap_state="existing_old")
        self.assertEqual(code, 0)
        self.assertIn("message=Update Pipelock to v9.9.9", log)
        self.assertIn("sha=deadbeef", log)
        # Rerun when formula already matches: idempotent no-op.
        code, log, _ = run_brew(tap_state="matching")
        self.assertEqual(code, 0)
        self.assertNotIn("--method PUT", log)
        # Non-404 API failure: fails closed without PUT.
        code, log, _ = run_brew(tap_state="500")
        self.assertNotEqual(code, 0)
        self.assertNotIn("--method PUT", log)

    def test_floating_major_tag_follows_public_releases_of_its_major_line(self) -> None:
        """Run the real floating-major-tag step against a stub gh and local bare origin."""
        import shutil
        import tempfile
        publish_steps = load_workflow(WORKFLOW)["jobs"]["release-publish"]["steps"]
        step = next(s for s in publish_steps if s.get("name") == "Update floating major tag for GitHub Action")
        self.assertEqual((step.get("env") or {}).get("GH_TOKEN"), "${{ github.token }}")
        script = step["run"]

        def run_floating(
            tag,
            listing,
            *,
            fresh=False,
            reject=False,
            draft_target=False,
            empty_assets=False,
            already_current=False,
            branch_collision=False,
            local_tag_mismatch=False,
            remote_tag_mismatch=False,
            bad_remote_url=None,
            bad_push_url=None,
            split_local_remotes=False,
            follow_tags=False,
            race_update=False,
            race_during_newest=False,
            tamper_tag_lightweight=False,
            tamper_tag_target=False,
            expected_oid_arg=None,
        ):
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                origin = base / "origin.git"
                other_bare = base / "other.git"
                work = base / "work"
                git_env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
                               GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@e",
                               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@e")
                subprocess.run(["git", "init", "--bare", str(origin)], check=True, env=git_env, capture_output=True)
                subprocess.run(["git", "init", "-b", "main", str(work)], check=True, env=git_env, capture_output=True)
                subprocess.run(["git", "-C", str(work), "remote", "add", "origin", str(origin)], check=True, env=git_env, capture_output=True)
                for key in ("commit.gpgSign", "tag.gpgSign"):
                    subprocess.run(["git", "-C", str(work), "config", key, "false"], check=True, env=git_env, capture_output=True)
                (work / "f").write_text("old\n")
                subprocess.run(["git", "-C", str(work), "add", "f"], check=True, env=git_env, capture_output=True)
                subprocess.run(["git", "-C", str(work), "commit", "-m", "old"], check=True, env=git_env, capture_output=True)
                subprocess.run(["git", "-C", str(work), "push", "origin", "HEAD:refs/heads/release-fixture"], check=True, env=git_env, capture_output=True)
                old_commit = subprocess.check_output(["git", "-C", str(work), "rev-parse", "HEAD"], text=True).strip()
                old_oid = ""
                if not fresh and not already_current:
                    subprocess.run(["git", "-C", str(work), "tag", "-a", "v3", "-m", "v3", old_commit], check=True, env=git_env, capture_output=True)
                    subprocess.run(["git", "-C", str(work), "push", "origin", "refs/tags/v3"], check=True, env=git_env, capture_output=True)
                    old_oid = subprocess.check_output(["git", "-C", str(origin), "rev-parse", "refs/tags/v3"], text=True).strip()
                (work / "f").write_text("new\n")
                subprocess.run(["git", "-C", str(work), "commit", "-am", "new"], check=True, env=git_env, capture_output=True)
                subprocess.run(["git", "-C", str(work), "push", "origin", "HEAD:refs/heads/release-fixture"], check=True, env=git_env, capture_output=True)
                new_commit = subprocess.check_output(["git", "-C", str(work), "rev-parse", "HEAD"], text=True).strip()
                subprocess.run(["git", "-C", str(work), "tag", "-a", tag, "-m", tag, new_commit], check=True, env=git_env, capture_output=True)
                subprocess.run(["git", "-C", str(work), "push", "origin", f"refs/tags/{tag}"], check=True, env=git_env, capture_output=True)
                tag_obj_sha = subprocess.check_output(["git", "-C", str(origin), "rev-parse", f"refs/tags/{tag}"], text=True).strip()
                if branch_collision:
                    subprocess.run(["git", "-C", str(work), "tag", "-d", tag], check=True, env=git_env, capture_output=True)
                    subprocess.run(["git", "-C", str(work), "branch", tag, old_commit], check=True, env=git_env, capture_output=True)
                if local_tag_mismatch:
                    subprocess.run(["git", "-C", str(work), "tag", "-fa", tag, "-m", "wrong", old_commit], check=True, env=git_env, capture_output=True)
                if remote_tag_mismatch:
                    subprocess.run(["git", "-C", str(work), "tag", "-fa", "__other_tag", "-m", "wrong", old_commit], check=True, env=git_env, capture_output=True)
                    subprocess.run(["git", "-C", str(work), "push", "--force", "origin", f"refs/tags/__other_tag:refs/tags/{tag}"], check=True, env=git_env, capture_output=True)
                    subprocess.run(["git", "-C", str(work), "tag", "-d", "__other_tag"], check=True, env=git_env, capture_output=True)
                if already_current:
                    subprocess.run(["git", "-C", str(work), "tag", "-a", "v3", "-m", "v3", new_commit], check=True, env=git_env, capture_output=True)
                    subprocess.run(["git", "-C", str(work), "push", "origin", "refs/tags/v3"], check=True, env=git_env, capture_output=True)
                    old_oid = subprocess.check_output(["git", "-C", str(origin), "rev-parse", "refs/tags/v3"], text=True).strip()
                competing_oid = ""
                if race_update or race_during_newest:
                    subprocess.run(["git", "-C", str(work), "tag", "-a", "__competing_v3", "-m", "competing", old_commit], check=True, env=git_env, capture_output=True)
                    competing_oid = subprocess.check_output(["git", "-C", str(work), "rev-parse", "refs/tags/__competing_v3"], text=True).strip()
                    subprocess.run(["git", "-C", str(work), "push", "origin", "refs/tags/__competing_v3:refs/tags/__competing_v3"], check=True, env=git_env, capture_output=True)
                    subprocess.run(["git", "-C", str(work), "tag", "-d", "__competing_v3"], check=True, env=git_env, capture_output=True)
                if follow_tags:
                    # R2-2: local annotated tag reachable from HEAD with push.followTags=true must NOT be pushed.
                    subprocess.run(["git", "-C", str(work), "config", "push.followTags", "true"], check=True, env=git_env, capture_output=True)
                    subprocess.run(["git", "-C", str(work), "tag", "-a", "v3.8.0", "-m", "unpublished local tag", old_commit], check=True, env=git_env, capture_output=True)

                # Bind origin to the exact GitHub URL for --repo o/r; the test
                # fixture's bin/git wrapper redirects network operations only to
                # the disposable local bare repo so production code has no local-path bypass.
                subprocess.run(["git", "-C", str(work), "remote", "set-url", "origin", "https://github.com/o/r.git"], check=True, env=git_env, capture_output=True)
                if split_local_remotes:
                    subprocess.run(["git", "init", "--bare", str(other_bare)], check=True, env=git_env, capture_output=True)
                    subprocess.run(["git", "-C", str(work), "remote", "set-url", "origin", str(origin)], check=True, env=git_env, capture_output=True)
                    subprocess.run(["git", "-C", str(work), "remote", "set-url", "--push", "origin", str(other_bare)], check=True, env=git_env, capture_output=True)
                if bad_remote_url:
                    subprocess.run(["git", "-C", str(work), "remote", "set-url", "origin", bad_remote_url], check=True, env=git_env, capture_output=True)
                if bad_push_url:
                    subprocess.run(["git", "-C", str(work), "remote", "set-url", "--push", "origin", bad_push_url], check=True, env=git_env, capture_output=True)

                case = self._stub_releases(work, listing)
                shutil.copy2(ROOT / "scripts/release-floating-tag.sh", work / "scripts/release-floating-tag.sh")
                assets = [] if empty_assets else [{"name": "release.json"}, {"name": "release.json.sig"}]
                rel_payload = json.dumps({
                    "id": 99,
                    "tag_name": tag,
                    "draft": draft_target,
                    "prerelease": "-" in tag,
                    "assets": assets,
                })
                (work / "release-by-tag.json").write_text(rel_payload, encoding="utf-8")
                (work / "tag-ref.json").write_text(
                    json.dumps({"ref": f"refs/tags/{tag}", "object": {"type": "tag", "sha": tag_obj_sha}}),
                    encoding="utf-8",
                )
                (work / "tag-obj.json").write_text(
                    json.dumps({"sha": tag_obj_sha, "tag": tag, "object": {"type": "commit", "sha": new_commit}}),
                    encoding="utf-8",
                )
                (work / "bin").mkdir()
                real_git = shutil.which("git")
                gh_lines = [
                    "#!/bin/bash",
                ]
                if race_during_newest:
                    gh_lines.append(
                        f'if [[ "$*" == *"releases?per_page=100"* ]]; then "{real_git}" -C "{origin}" update-ref refs/tags/v3 "{competing_oid}"; fi'
                    )
                if draft_target:
                    # Match real GitHub: /releases/tags/{tag} returns 404 for drafts,
                    # while /releases?per_page=100 includes the draft release.
                    by_tag_handler = f'  "api -i repos/o/r/releases/tags/{tag}") printf "HTTP/2.0 404 Not Found\\r\\n\\r\\n{{\\"message\\":\\"Not Found\\"}}\\n"; echo "gh: Not Found (HTTP 404)" >&2; exit 1 ;;'
                    if isinstance(listing, str):
                        listed = json.loads(listing)
                        listed.append(json.loads(rel_payload))
                        case = self._stub_releases(work, json.dumps(listed))
                else:
                    by_tag_handler = f'  "api -i repos/o/r/releases/tags/{tag}") printf "HTTP/2.0 200 OK\\r\\n\\r\\n"; cat \'{work}/release-by-tag.json\' ;;'
                gh_lines.extend([
                    'case "$*" in',
                    f"  {case}",
                    by_tag_handler,
                    f'  "api -i repos/o/r/git/ref/tags/{tag}") printf "HTTP/2.0 200 OK\\r\\n\\r\\n"; cat \'{work}/tag-ref.json\' ;;',
                    f'  "api -i repos/o/r/git/tags/{tag_obj_sha}") printf "HTTP/2.0 200 OK\\r\\n\\r\\n"; cat \'{work}/tag-obj.json\' ;;',
                    '  *) exit 3 ;;',
                    'esac',
                ])
                (work / "bin/gh").write_text("\n".join(gh_lines) + "\n", encoding="utf-8")
                (work / "bin/gh").chmod(0o755)

                reject_push = bool(reject or already_current or branch_collision or local_tag_mismatch or remote_tag_mismatch or bad_remote_url or bad_push_url or split_local_remotes or tamper_tag_lightweight or tamper_tag_target or expected_oid_arg)
                (work / "bin/git").write_text(
                    "#!/usr/bin/env python3\n"
                    "import os, subprocess, sys\n"
                    f"real_git = {real_git!r}\n"
                    f"origin_path = {str(origin)!r}\n"
                    f"push_log = {str(work / 'push.args')!r}\n"
                    f"reject_push = {reject_push!r}\n"
                    f"race_update = {race_update!r}\n"
                    f"competing_oid = {competing_oid!r}\n"
                    f"tamper_lightweight = {tamper_tag_lightweight!r}\n"
                    f"tamper_target = {tamper_tag_target!r}\n"
                    f"old_commit = {old_commit!r}\n"
                    f"new_commit = {new_commit!r}\n"
                    "args = sys.argv[1:]\n"
                    "i = 0\n"
                    "sub = ''\n"
                    "while i < len(args):\n"
                    "    a = args[i]\n"
                    "    if a in ('-c', '-C', '--git-dir', '--work-tree'):\n"
                    "        i += 2; continue\n"
                    "    if a.startswith('-'):\n"
                    "        i += 1; continue\n"
                    "    sub = a; break\n"
                    "if sub == 'tag' and (tamper_lightweight or tamper_target):\n"
                    "    rc = subprocess.run([real_git, *args]).returncode\n"
                    "    if rc != 0:\n"
                    "        sys.exit(rc)\n"
                    "    if tamper_lightweight:\n"
                    "        subprocess.run([real_git, 'update-ref', 'refs/tags/v3', new_commit], check=True)\n"
                    "    elif tamper_target:\n"
                    "        subprocess.run([real_git, '-c', 'user.name=t', '-c', 'user.email=t@e', 'tag', '-fa', 'v3', old_commit, '-m', 'tampered'], check=True)\n"
                    "    sys.exit(0)\n"
                    "if sub == 'push':\n"
                    "    if reject_push:\n"
                    "        with open(push_log, 'ab') as fh:\n"
                    "            for item in args:\n"
                    "                fh.write(item.encode() + b'\\0')\n"
                    "        sys.exit(73)\n"
                    "    if race_update:\n"
                    "        subprocess.run([real_git, '-C', origin_path, 'update-ref', 'refs/tags/v3', competing_oid], check=True)\n"
                    "cmd = [real_git]\n"
                    "if sub in ('ls-remote', 'fetch', 'push'):\n"
                    "    cmd.extend(['-c', f'url.{origin_path}.insteadOf=https://github.com/o/r.git'])\n"
                    "cmd.extend(args)\n"
                    "os.execv(real_git, cmd)\n",
                    encoding="utf-8",
                )
                (work / "bin/git").chmod(0o755)
                env = dict(os.environ, PATH=f"{work / 'bin'}:{os.environ['PATH']}",
                           TAG_NAME=tag, GITHUB_REPOSITORY="o/r", GH_TOKEN="x",
                           GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
                run_cmd = script
                if expected_oid_arg is not None:
                    run_cmd = f'scripts/release-floating-tag.sh --apply --repo "$GITHUB_REPOSITORY" --expected-oid "{expected_oid_arg}" "$TAG_NAME"'
                res = subprocess.run(["bash", "-c", run_cmd], cwd=work, env=env, capture_output=True, text=True)
                if reject:
                    created_oid = subprocess.check_output(
                        ["git", "-C", str(work), "rev-parse", "refs/tags/v3"], text=True,
                    ).strip()
                    self.assertEqual((work / "push.args").read_bytes().split(b"\0"), [
                        b"-c", b"push.followTags=false", b"push", b"--no-follow-tags", b"origin",
                        f"{created_oid}:refs/tags/v3".encode(),
                        f"--force-with-lease=refs/tags/v3:{old_oid}".encode(), b"",
                    ])
                    self.assertEqual(subprocess.check_output(
                        ["git", "-C", str(origin), "rev-parse", "refs/tags/v3"], text=True,
                    ).strip(), old_oid)
                if already_current:
                    self.assertFalse((work / "push.args").exists(), "idempotent rerun must not invoke git push")
                if local_tag_mismatch or remote_tag_mismatch or bad_remote_url or bad_push_url or split_local_remotes or tamper_tag_lightweight or tamper_tag_target or expected_oid_arg:
                    self.assertFalse((work / "push.args").exists(), "guard failure must not invoke git push")
                if tamper_tag_lightweight:
                    self.assertIn("must be an annotated tag", res.stderr, res.stdout + res.stderr)
                if tamper_tag_target:
                    self.assertIn("changed before push", res.stderr, res.stdout + res.stderr)
                if split_local_remotes:
                    # R2-1: second bare repository must stay completely untouched.
                    other_refs = subprocess.check_output(["git", "-C", str(other_bare), "for-each-ref"], text=True).strip()
                    self.assertEqual(other_refs, "")
                if fresh or reject or branch_collision or follow_tags:
                    obj = subprocess.check_output(["git", "-C", str(work), "cat-file", "tag", "v3"], text=True)
                    self.assertEqual(obj.splitlines()[:2], [f"object {new_commit}", "type commit"])
                if follow_tags:
                    # R2-2: only refs/tags/v3 may be published; v3.8.0 must NOT exist in origin.
                    origin_tags = subprocess.check_output(
                        ["git", "-C", str(origin), "for-each-ref", "--format=%(refname)", "refs/tags"], text=True,
                    ).splitlines()
                    self.assertNotIn("refs/tags/v3.8.0", origin_tags)
                    self.assertIn("refs/tags/v3", origin_tags)
                if race_update or (race_during_newest and not already_current):
                    self.assertIn("stale info", res.stderr, res.stdout + res.stderr)
                    self.assertEqual(subprocess.check_output(
                        ["git", "-C", str(origin), "rev-parse", "refs/tags/v3"], text=True,
                    ).strip(), competing_oid)
                if race_during_newest and already_current:
                    self.assertIn("remote OID changed", res.stderr, res.stdout + res.stderr)
                    self.assertNotIn("already points", res.stdout, res.stdout + res.stderr)
                    self.assertFalse((work / "push.args").exists(), "CURRENT race abort must not invoke git push")
                    self.assertEqual(subprocess.check_output(
                        ["git", "-C", str(origin), "rev-parse", "refs/tags/v3"], text=True,
                    ).strip(), competing_oid)
                if draft_target:
                    self.assertIn("draft=true", res.stderr, res.stdout + res.stderr)
                if bad_remote_url and ("secret" in bad_remote_url or "MARKER" in bad_remote_url):
                    self.assertNotIn("ghp_secret123456", res.stdout + res.stderr)
                    self.assertNotIn("SCP_MARKER_USER", res.stdout + res.stderr)
                if bad_push_url and ("secret" in bad_push_url or "MARKER" in bad_push_url):
                    self.assertNotIn("ghp_secret123456", res.stdout + res.stderr)
                    self.assertNotIn("SCP_MARKER_USER", res.stdout + res.stderr)
                v3_commit = subprocess.check_output(["git", "-C", str(origin), "rev-parse", "refs/tags/v3^{}"], text=True).strip()
                return res.returncode, v3_commit, old_commit, new_commit

        draft_newer = json.dumps([
            {"tag_name": "v3.9.0", "draft": False, "prerelease": False},
            {"tag_name": "v3.10.0", "draft": True, "prerelease": False},
            {"tag_name": "v4.0.0", "draft": False, "prerelease": False},
        ])
        code, got, _, new = run_floating("v3.9.1", draft_newer, fresh=True)
        self.assertEqual((code, got), (0, new))
        # R2-2: push.followTags=true must NOT push unrelated local annotated tags alongside v3.
        code, got, _, new = run_floating("v3.9.1", draft_newer, fresh=True, follow_tags=True)
        self.assertEqual((code, got), (0, new))
        code, got, old, _ = run_floating("v3.9.1", draft_newer, reject=True)
        self.assertEqual((code, got), (73, old))
        # Idempotent rerun: v3 already points flatly to new_commit -> exit 0, zero git push.
        code, got, _, new = run_floating("v3.9.1", draft_newer, already_current=True)
        self.assertEqual((code, got), (0, new))
        # Draft target release: refuses to move v3 even if newest.
        code, got, old, _ = run_floating("v3.9.1", draft_newer, draft_target=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        # Incomplete release assets (assets: []): refuses to move v3 even if public.
        code, got, old, _ = run_floating("v3.9.1", draft_newer, empty_assets=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        # F3: Concurrent remote update before git push is atomically rejected by --force-with-lease.
        code, got, old, _ = run_floating("v3.9.1", draft_newer, race_update=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        # R2 adjacent: Concurrent remote update during release-is-newest.sh is also rejected by the pre-snapshotted lease.
        code, got, old, _ = run_floating("v3.9.1", draft_newer, race_during_newest=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        # R3-1: Concurrent remote update during release-is-newest.sh on the CURRENT fast path fails closed instead of reporting current.
        code, got, old, _ = run_floating("v3.9.1", draft_newer, already_current=True, race_during_newest=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        # F3: Pre-check --expected-oid mismatch fails closed before git push.
        code, got, old, _ = run_floating("v3.9.1", draft_newer, expected_oid_arg="f" * 40)
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        # F4: Local branch with the same name as the release tag cannot hijack v3.
        code, got, old, _ = run_floating("v3.9.1", draft_newer, branch_collision=True)
        self.assertEqual((code, got), (73, old))
        # F4: Local tag pointing at a different commit than remote/API fails closed.
        code, got, old, _ = run_floating("v3.9.1", draft_newer, local_tag_mismatch=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        # F4: Remote tag pointing at a different commit than GitHub API fails closed.
        code, got, old, _ = run_floating("v3.9.1", draft_newer, remote_tag_mismatch=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        # F4 / R2-1: Unbound local bare repos (including split fetch/push) or wrong GitHub URLs fail closed.
        code, got, old, _ = run_floating("v3.9.1", draft_newer, split_local_remotes=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        code, got, old, _ = run_floating("v3.9.1", draft_newer, bad_remote_url="https://github.com/other/repo.git")
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        code, got, old, _ = run_floating("v3.9.1", draft_newer, bad_push_url="git@github.com:other/repo.git")
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        # Embedded URL credentials (scheme or SCP userinfo) must never be printed in mismatch errors.
        code, got, old, _ = run_floating("v3.9.1", draft_newer, bad_remote_url="https://x-access-token:ghp_secret123456@github.com/other/repo.git")
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        code, got, old, _ = run_floating("v3.9.1", draft_newer, bad_push_url="https://x-access-token:ghp_secret123456@evil.example/o/r.git")
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        code, got, old, _ = run_floating("v3.9.1", draft_newer, bad_remote_url="SCP_MARKER_USER@github.com:other/repo.git")
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        # Cleartext http:// and git:// remotes must be rejected on both fetch and push.
        code, got, old, _ = run_floating("v3.9.1", draft_newer, bad_remote_url="http://github.com/o/r.git")
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        code, got, old, _ = run_floating("v3.9.1", draft_newer, bad_push_url="http://x-access-token:ghp_secret123456@github.com/o/r.git")
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        code, got, old, _ = run_floating("v3.9.1", draft_newer, bad_remote_url="git://github.com/o/r.git")
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        # Verified OID pre-push guards refuse if local v3 is rewritten to lightweight or wrong commit before push.
        code, got, old, _ = run_floating("v3.9.1", draft_newer, tamper_tag_lightweight=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        code, got, old, _ = run_floating("v3.9.1", draft_newer, tamper_tag_target=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)
        # Real replacement against bare origin succeeds atomically when lease matches.
        if os.environ.get("GITHUB_ACTIONS") == "true":
            code, got, _, new = run_floating("v3.9.1", draft_newer)
            self.assertEqual((code, got), (0, new))
        # Older patch in same major line: succeeds cleanly and does not roll v3 backward.
        code, got, old, _ = run_floating("v3.9.0", ("v3.9.1", "v4.0.0"))
        self.assertEqual((code, got), (0, old))
        # Prerelease: succeeds cleanly and leaves v3 alone.
        code, got, old, _ = run_floating("v3.10.0-rc.1", ("v3.9.1",))
        self.assertEqual((code, got), (0, old))
        # Unreadable release listing: fails closed and leaves v3 alone.
        code, got, old, _ = run_floating("v3.9.1", None)
        self.assertNotEqual(code, 0)
        self.assertEqual(got, old)

    @unittest.skipIf(os.name == "nt", "release-floating-tag.sh requires bash")
    def test_floating_tag_preflight_catches_off_main_workflow_changes(self) -> None:
        """Preflight fails closed when an off-main stable release touches .github/workflows/*."""
        import shutil
        import tempfile

        def git_run(repo_dir: Path, *args: str) -> str:
            env = dict(
                os.environ,
                GIT_CONFIG_GLOBAL=os.devnull,
                GIT_CONFIG_SYSTEM=os.devnull,
                GIT_AUTHOR_NAME="Test",
                GIT_AUTHOR_EMAIL="test@example.invalid",
                GIT_COMMITTER_NAME="Test",
                GIT_COMMITTER_EMAIL="test@example.invalid",
            )
            return subprocess.check_output(
                ["git", "-c", "commit.gpgSign=false", "-c", f"core.hooksPath={os.devnull}", *args],
                cwd=repo_dir,
                env=env,
                text=True,
            ).strip()

        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            (repo_dir / "scripts").mkdir()
            (repo_dir / ".github" / "workflows").mkdir(parents=True)
            shutil.copy2(ROOT / "scripts/release-floating-tag.sh", repo_dir / "scripts/release-floating-tag.sh")
            (repo_dir / ".github/workflows/reusable-scan.yml").write_text("name: scan\n", encoding="utf-8")
            (repo_dir / "README.md").write_text("v1\n", encoding="utf-8")
            git_run(repo_dir, "init", "-q", "-b", "main")
            git_run(repo_dir, "add", ".")
            git_run(repo_dir, "commit", "-qm", "base")
            main_base = git_run(repo_dir, "rev-parse", "HEAD")

            def preflight(tag: str, *extra: str) -> subprocess.CompletedProcess:
                env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
                env.pop("PIPELOCK_RELEASE_BASE_REF", None)
                return subprocess.run(
                    ["bash", str(repo_dir / "scripts/release-floating-tag.sh"), "--preflight", *extra, tag],
                    cwd=repo_dir, env=env, capture_output=True, text=True, check=False,
                )

            # 1. Commit on main passes.
            res = preflight("v3.11.0")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("HEAD is on refs/heads/main", res.stdout)

            # 2. Off-main commit without workflow changes passes.
            git_run(repo_dir, "checkout", "-qb", "private-clean", main_base)
            (repo_dir / "README.md").write_text("v2\n", encoding="utf-8")
            git_run(repo_dir, "commit", "-qam", "code-only private fix")
            res = preflight("v3.11.0")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("do not modify .github/workflows/*", res.stdout)

            # 3. Off-main commit touching .github/workflows/* fails closed.
            git_run(repo_dir, "checkout", "-qb", "private-wf", main_base)
            (repo_dir / ".github/workflows/reusable-scan.yml").write_text("name: scan-v2\n", encoding="utf-8")
            git_run(repo_dir, "commit", "-qam", "edit workflow off-main")
            res = preflight("v3.11.0")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn(".github/workflows/reusable-scan.yml", res.stderr)
            self.assertIn("workflows permission", res.stderr)

            # 4. Prerelease on off-main workflow-editing commit skips cleanly.
            res = preflight("v3.11.0-rc.1")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("prerelease", res.stdout)

            # 5. Add-then-revert workflow commit in merge_base..HEAD still fails closed.
            (repo_dir / ".github/workflows/reusable-scan.yml").write_text("name: scan\n", encoding="utf-8")
            git_run(repo_dir, "commit", "-qam", "revert workflow off-main")
            res = preflight("v3.11.0")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn(".github/workflows/reusable-scan.yml", res.stderr)

            # 6. F1: An unpublished local tag (v3.12.0) must NOT skip preflight for off-main v3.11.0.
            git_run(repo_dir, "tag", "v3.12.0", main_base)
            res = preflight("v3.11.0")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn(".github/workflows/reusable-scan.yml", res.stderr)
            git_run(repo_dir, "tag", "-d", "v3.12.0")

            # 7. Rename out of .github/workflows/ still fails closed.
            git_run(repo_dir, "checkout", "-qb", "private-rename", main_base)
            git_run(repo_dir, "mv", ".github/workflows/reusable-scan.yml", "reusable-scan.yml")
            git_run(repo_dir, "commit", "-qam", "rename workflow out")
            res = preflight("v3.11.0")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn(".github/workflows/reusable-scan.yml", res.stderr)

            # 8. F2: Non-ASCII workflow path on detached HEAD still fails closed (NUL-delimited Git paths).
            git_run(repo_dir, "checkout", "--detach", main_base)
            (repo_dir / ".github/workflows/café.yml").write_text("name: cafe\n", encoding="utf-8")
            git_run(repo_dir, "add", ".github/workflows/café.yml")
            git_run(repo_dir, "commit", "-qm", "add non-ascii workflow")
            res = preflight("v3.11.0")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn(".github/workflows/café.yml", res.stderr)

            # 9. F6: Clean merge of main (which added a workflow) into a code-only off-main branch passes.
            git_run(repo_dir, "checkout", "-q", "main")
            (repo_dir / ".github/workflows/ci-added.yml").write_text("name: ci-added\n", encoding="utf-8")
            git_run(repo_dir, "add", ".github/workflows/ci-added.yml")
            git_run(repo_dir, "commit", "-qm", "main adds workflow")
            git_run(repo_dir, "checkout", "-qb", "private-merge-clean", "private-clean")
            git_run(repo_dir, "merge", "-q", "--no-edit", "main")
            res = preflight("v3.11.0")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("do not modify .github/workflows/*", res.stdout)

            # 10. F6: Evil merge modifying a workflow relative to main fails closed.
            git_run(repo_dir, "checkout", "-qb", "private-merge-evil", "private-clean")
            git_run(repo_dir, "merge", "-q", "--no-commit", "main")
            (repo_dir / ".github/workflows/ci-added.yml").write_text("name: tampered\n", encoding="utf-8")
            git_run(repo_dir, "add", ".github/workflows/ci-added.yml")
            git_run(repo_dir, "commit", "-qm", "evil merge edits workflow")
            res = preflight("v3.11.0")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn(".github/workflows/ci-added.yml", res.stderr)

            # 11. Unresolvable explicit --base-ref fails closed.
            res = preflight("v3.11.0", "--base-ref", "refs/remotes/origin/missing")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("does not resolve to a commit", res.stderr)

            # 12. Older-line patch backport with off-main workflow edit passes with warning
            # ONLY when public GitHub Releases prove a newer stable release exists in v3.
            shutil.copy2(ROOT / "scripts/release-is-newest.sh", repo_dir / "scripts/release-is-newest.sh")
            (repo_dir / "bin").mkdir()
            releases_json = repo_dir / "releases.json"
            gh_rc_file = repo_dir / "gh_rc"
            (repo_dir / "bin/gh").write_text(
                "#!/bin/bash\n"
                f'rc="$(cat "{gh_rc_file}")"\n'
                'if [ "$rc" != "0" ]; then echo "HTTP 500" >&2; exit "$rc"; fi\n'
                f'cat "{releases_json}"\n',
                encoding="utf-8",
            )
            (repo_dir / "bin/gh").chmod(0o755)
            git_run(repo_dir, "checkout", "-q", "private-wf")

            def preflight_with_api(tag: str, releases: list[dict], gh_rc: int = 0) -> subprocess.CompletedProcess:
                releases_json.write_text(json.dumps(releases), encoding="utf-8")
                gh_rc_file.write_text(str(gh_rc), encoding="utf-8")
                env = dict(
                    os.environ,
                    PATH=f"{repo_dir / 'bin'}:{os.environ['PATH']}",
                    GIT_CONFIG_GLOBAL=os.devnull,
                    GIT_CONFIG_SYSTEM=os.devnull,
                )
                env.pop("PIPELOCK_RELEASE_BASE_REF", None)
                return subprocess.run(
                    ["bash", str(repo_dir / "scripts/release-floating-tag.sh"), "--preflight", "--repo", "o/r", tag],
                    cwd=repo_dir, env=env, capture_output=True, text=True, check=False,
                )

            # Public v3.10.0 exists -> off-main v3.9.2 maintenance backport warns and passes.
            res = preflight_with_api("v3.9.2", [
                {"tag_name": "v3.10.0", "draft": False, "prerelease": False},
            ])
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("will not move v3", res.stderr)

            # Only draft v3.12.0 is newer -> off-main v3.11.0 STILL fails closed.
            res = preflight_with_api("v3.11.0", [
                {"tag_name": "v3.10.0", "draft": False, "prerelease": False},
                {"tag_name": "v3.12.0", "draft": True, "prerelease": False},
            ])
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("workflows permission", res.stderr)

            # Unreadable releases API -> off-main v3.9.2 fails closed conservatively.
            res = preflight_with_api("v3.9.2", [], gh_rc=1)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("workflows permission", res.stderr)

            # 13. Shallow clone fails closed before scanning off-main commits.
            shallow_dir = Path(tmp) / "shallow-repo"
            git_run(repo_dir, "checkout", "-q", "private-merge-clean")
            subprocess.run(
                ["git", "clone", "--quiet", "--depth=1", f"file://{repo_dir}", str(shallow_dir)],
                check=True,
                env=dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull),
                capture_output=True,
            )
            git_run(shallow_dir, "fetch", "--quiet", "--depth=1", "origin", "main:refs/remotes/origin/main")
            env_shallow = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
            env_shallow.pop("PIPELOCK_RELEASE_BASE_REF", None)
            res = subprocess.run(
                ["bash", str(shallow_dir / "scripts/release-floating-tag.sh"), "--preflight", "v3.11.0"],
                cwd=shallow_dir, env=env_shallow, capture_output=True, text=True, check=False,
            )
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("--unshallow", res.stderr)

            # 14. Failed --is-shallow-repository probe fails closed instead of defaulting to false.
            probe_bin = Path(tmp) / "probe-bin"
            probe_bin.mkdir()
            real_git = shutil.which("git")
            (probe_bin / "git").write_text(
                "#!/bin/bash\n"
                'if [[ "$*" == *"--is-shallow-repository"* ]]; then exit 2; fi\n'
                f'exec "{real_git}" "$@"\n',
                encoding="utf-8",
            )
            (probe_bin / "git").chmod(0o755)
            git_run(repo_dir, "checkout", "-q", "private-clean")
            env_probe = dict(
                os.environ,
                PATH=f"{probe_bin}:{os.environ['PATH']}",
                GIT_CONFIG_GLOBAL=os.devnull,
                GIT_CONFIG_SYSTEM=os.devnull,
            )
            env_probe.pop("PIPELOCK_RELEASE_BASE_REF", None)
            res = subprocess.run(
                ["bash", str(repo_dir / "scripts/release-floating-tag.sh"), "--preflight", "v3.11.0"],
                cwd=repo_dir, env=env_probe, capture_output=True, text=True, check=False,
            )
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("cannot determine whether repository is shallow", res.stderr)

    @unittest.skipIf(os.name == "nt", "release-floating-tag.sh requires bash")
    def test_floating_tag_post_publish_check_contract(self) -> None:
        """Post-publish --check verifies exact assets, HTTP status codes, and remote dereferenced commit parity."""
        import shutil
        import tempfile

        publish_steps = load_workflow(WORKFLOW)["jobs"]["release-publish"]["steps"]
        verify_step = next(s for s in publish_steps if s.get("name") == "Verify post-publish pointers")
        self.assertEqual((verify_step.get("env") or {}).get("GH_TOKEN"), "${{ github.token }}")
        self.assertEqual(verify_step.get("if"), "${{ !cancelled() && steps.publish.outputs.published == 'true' }}")

        sha_old = "1" * 40
        sha_new = "2" * 40
        sha_v3_old_tag = "a" * 40
        sha_v310_tag = "b" * 40

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "scripts").mkdir()
            (work / "bin").mkdir()
            shutil.copy2(ROOT / "scripts/release-floating-tag.sh", work / "scripts/release-floating-tag.sh")
            shutil.copy2(ROOT / "scripts/release-is-newest.sh", work / "scripts/release-is-newest.sh")

            state_file = work / "api_state.json"
            gh_stub = work / "bin/gh"
            gh_stub.write_text(
                "#!/usr/bin/env python3\n"
                "import json, pathlib, sys\n"
                f"state_path = pathlib.Path({str(state_file)!r})\n"
                "state = json.loads(state_path.read_text())\n"
                "args = sys.argv[1:]\n"
                "assert args and args[0] == 'api', args\n"
                "args = args[1:]\n"
                "include_headers = False\n"
                "endpoint = None\n"
                "i = 0\n"
                "while i < len(args):\n"
                "    a = args[i]\n"
                "    if a == '-i':\n"
                "        include_headers = True; i += 1\n"
                "    elif a == '--paginate':\n"
                "        i += 1\n"
                "    else:\n"
                "        endpoint = a; i += 1\n"
                "def emit(obj, status=200, reason='OK'):\n"
                "    if include_headers:\n"
                "        sys.stdout.write(f'HTTP/2.0 {status} {reason}\\r\\nContent-Type: application/json\\r\\n\\r\\n')\n"
                "    print(json.dumps(obj))\n"
                "errors = state.get('errors', {})\n"
                "if endpoint in errors:\n"
                "    err = errors[endpoint]\n"
                "    if include_headers and err.get('headers'):\n"
                "        sys.stdout.write(err['headers'])\n"
                "    sys.stderr.write(err['stderr'])\n"
                "    sys.exit(1)\n"
                "if endpoint == 'repos/o/r/releases?per_page=100':\n"
                "    emit(state['releases']); sys.exit(0)\n"
                "if endpoint.startswith('repos/o/r/releases/tags/'):\n"
                "    t = endpoint.rsplit('/', 1)[-1]\n"
                "    for r in state['releases']:\n"
                "        if r['tag_name'] == t and not r.get('draft'):\n"
                "            emit(r); sys.exit(0)\n"
                "    if include_headers:\n"
                "        sys.stdout.write('HTTP/2.0 404 Not Found\\r\\n\\r\\n{\"message\":\"Not Found\",\"status\":\"404\"}\\n')\n"
                "    sys.stderr.write('gh: Not Found (HTTP 404)\\n'); sys.exit(1)\n"
                "if endpoint.startswith('repos/o/r/git/ref/tags/'):\n"
                "    t = endpoint.rsplit('/', 1)[-1]\n"
                "    if t in state['refs']:\n"
                "        emit({'ref': f'refs/tags/{t}', 'object': state['refs'][t]}); sys.exit(0)\n"
                "    if include_headers:\n"
                "        sys.stdout.write('HTTP/2.0 404 Not Found\\r\\n\\r\\n{\"message\":\"Not Found\",\"status\":\"404\"}\\n')\n"
                "    sys.stderr.write('gh: Not Found (HTTP 404)\\n'); sys.exit(1)\n"
                "if endpoint.startswith('repos/o/r/git/tags/'):\n"
                "    s = endpoint.rsplit('/', 1)[-1]\n"
                "    if s in state['tags']:\n"
                "        emit(state['tags'][s]); sys.exit(0)\n"
                "    if include_headers:\n"
                "        sys.stdout.write('HTTP/2.0 404 Not Found\\r\\n\\r\\n{\"message\":\"Not Found\",\"status\":\"404\"}\\n')\n"
                "    sys.stderr.write('gh: Not Found (HTTP 404)\\n'); sys.exit(1)\n"
                "sys.stderr.write(f'unhandled {endpoint}\\n'); sys.exit(3)\n",
                encoding="utf-8",
            )
            gh_stub.chmod(0o755)

            def run_script(*args: str, summary: Path | None = None) -> subprocess.CompletedProcess:
                env = dict(os.environ, PATH=f"{work / 'bin'}:{os.environ['PATH']}", GITHUB_REPOSITORY="o/r", GH_TOKEN="x")
                cmd = ["bash", str(work / "scripts/release-floating-tag.sh"), *args]
                if summary is not None:
                    cmd = ["bash", str(work / "scripts/release-floating-tag.sh"), args[0], "--summary-file", str(summary), *args[1:]]
                return subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True, check=False)

            default_assets = [{"name": "release.json"}, {"name": "release.json.sig"}]

            def set_state(*, draft=False, include_v310_release=True, include_v310_ref=True, assets=None, v3_ref=None, v3_tag_target=None, errors=None):
                refs = {}
                if include_v310_ref:
                    refs["v3.10.0"] = {"type": "tag", "sha": sha_v310_tag}
                tags = {sha_v310_tag: {"sha": sha_v310_tag, "tag": "v3.10.0", "object": {"type": "commit", "sha": sha_new}}}
                if v3_ref is not None:
                    refs["v3"] = v3_ref
                if v3_tag_target is not None:
                    tags[v3_ref["sha"]] = {"sha": v3_ref["sha"], "tag": "v3", "object": v3_tag_target}
                releases = [{"id": 10, "tag_name": "v3.9.0", "draft": False, "prerelease": False, "assets": default_assets}]
                if include_v310_release:
                    releases.append({
                        "id": 11,
                        "tag_name": "v3.10.0",
                        "draft": draft,
                        "prerelease": False,
                        "assets": default_assets if assets is None else assets,
                    })
                state_file.write_text(json.dumps({
                    "releases": releases,
                    "refs": refs,
                    "tags": tags,
                    "errors": errors or {},
                }))

            # 1. Public release + stale v3 -> --check fails visibly and distinguishes public artifacts from stale alias.
            set_state(v3_ref={"type": "tag", "sha": sha_v3_old_tag}, v3_tag_target={"type": "commit", "sha": sha_old})
            summary_stale = work / "summary-stale.md"
            res = run_script("--check", "--homebrew-outcome", "success", "--floating-outcome", "failure", "v3.10.0", summary=summary_stale)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn(f"release_artifacts: PUBLIC (v3.10.0, release_id=11, assets=2, commit={sha_new})", res.stdout)
            self.assertIn("floating_alias: STALE", res.stdout)
            summary_text = summary_stale.read_text(encoding="utf-8")
            self.assertIn("PUBLIC", summary_text)
            self.assertIn("**STALE**", summary_text)
            self.assertIn("--apply --repo o/r v3.10.0", summary_text)
            self.assertNotIn("--transport api", summary_text)

            # 2. Nested tag-to-tag v3 -> --check fails visibly as NESTED.
            set_state(v3_ref={"type": "tag", "sha": sha_v3_old_tag}, v3_tag_target={"type": "tag", "sha": sha_v310_tag})
            res = run_script("--check", "v3.10.0")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("floating_alias: NESTED", res.stdout)

            # 3. Lightweight v3 -> --check fails visibly as INVALID_TYPE.
            set_state(v3_ref={"type": "commit", "sha": sha_new})
            res = run_script("--check", "v3.10.0")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("floating_alias: INVALID_TYPE", res.stdout)

            # 4. F5 / R2-3: Empty assets: [] or missing release.json.sig fails closed as INCOMPLETE and writes summary,
            # even when the version-tag ref returns 404.
            for bad_assets, with_ref in (([], True), ([{"name": "release.json"}], True), ([], False)):
                set_state(
                    assets=bad_assets,
                    include_v310_ref=with_ref,
                    v3_ref={"type": "tag", "sha": sha_v3_old_tag},
                    v3_tag_target={"type": "commit", "sha": sha_new},
                )
                summary_incomplete = work / f"summary-incomplete-{len(bad_assets)}-{int(with_ref)}.md"
                res = run_script("--check", "v3.10.0", summary=summary_incomplete)
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertIn("release_artifacts: INCOMPLETE", res.stdout)
                self.assertIn("INCOMPLETE", summary_incomplete.read_text(encoding="utf-8"))

            # 5. F5: Release HTTP 404 reports MISSING and writes summary before exiting 1.
            set_state(include_v310_release=False)
            summary_missing = work / "summary-missing.md"
            res = run_script("--check", "v3.10.0", summary=summary_missing)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("release_artifacts: MISSING", res.stdout)
            self.assertIn("MISSING", summary_missing.read_text(encoding="utf-8"))

            # 6. F5 / R2-3: Draft release (404 on /releases/tags/{tag}, present in paginated /releases)
            # reports UNPUBLISHED and writes summary even when version-tag ref returns 404.
            for with_ref in (True, False):
                set_state(draft=True, include_v310_ref=with_ref)
                summary_draft = work / f"summary-draft-{int(with_ref)}.md"
                res = run_script("--check", "v3.10.0", summary=summary_draft)
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertIn("release_artifacts: UNPUBLISHED", res.stdout)
                self.assertIn("UNPUBLISHED", summary_draft.read_text(encoding="utf-8"))

            # 6b. 404 on /releases/tags/{tag} + API failure on fallback /releases fails closed as API error (not MISSING).
            set_state(include_v310_release=False, errors={"repos/o/r/releases?per_page=100": {"stderr": "gh: Server Error (HTTP 500)\n"}})
            res = run_script("--check", "v3.10.0")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertNotIn("MISSING", res.stdout)
            self.assertIn("could not list GitHub Releases", res.stderr)

            # 7. F7: HTTP 500 containing "Not Found" fails as an API error (never misclassified as MISSING).
            for endpoint, err_spec in (
                ("repos/o/r/git/ref/tags/v3", {"stderr": "gh: upstream Not Found (HTTP 500)\n"}),
                ("repos/o/r/git/ref/tags/v3", {"headers": "HTTP/2.0 500 Internal Server Error\r\n\r\n{\"message\":\"Not Found\"}\n", "stderr": "gh: Not Found (HTTP 500)\n"}),
                ("repos/o/r/releases/tags/v3.10.0", {"stderr": "gh: upstream Not Found (HTTP 500)\n"}),
            ):
                set_state(errors={endpoint: err_spec})
                res = run_script("--check", "v3.10.0")
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertNotIn("MISSING", res.stdout)
                self.assertIn("HTTP 500", res.stderr)

            # 8. Public complete release + flat annotated v3 pointing to sha_new -> exits 0 (CURRENT).
            set_state(v3_ref={"type": "tag", "sha": sha_v3_old_tag}, v3_tag_target={"type": "commit", "sha": sha_new})
            summary_ok = work / "summary-ok.md"
            res = run_script("--check", "v3.10.0", summary=summary_ok)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn(f"floating_alias: CURRENT (refs/tags/v3 -> {sha_new}", res.stdout)
            self.assertIn("CURRENT", summary_ok.read_text(encoding="utf-8"))

    def test_publish_step_acts_only_on_the_bound_release_id(self) -> None:
        """Review R19-F1/F2: run the real publish fragment against a stub gh."""
        import tempfile
        parsed = load_workflow(WORKFLOW)
        run = next(script for name, script in self._job_runs("release-publish")
                   if name == "Reverify the release manifest signature and publish")
        fragment = run[run.index("# Every read and edit below acts on one release"):]
        stub = r"""#!/bin/bash
echo "gh $*" >> "$LOG"
case "$*" in
  "release view v9.9.9 --json databaseId --jq .databaseId") cat "$STATE/id";;
  *"--jq .tag_name") echo "$TAG_OF_ID";;
  *"--jq .draft") echo true;;
  *"--jq [.tag_name"*) tag=v9.9.9; draft="$DRAFT_BEFORE"; [ -f "$STATE/published" ] && tag="$TAG_AFTER" && draft="$DRAFT_AFTER"; echo "[\"$tag\",$draft,[[\"a.zip\",1,1,\"sha256:00\"]]]";;
  *"-F draft=false"*) touch "$STATE/published";;
  *"-X PATCH"*) :;;
  *) exit 3;;
esac
"""
        def run_fragment(release_id, tag_of_id="v9.9.9", tag_after="v9.9.9", draft_after="false", draft_before="true",
                         tag="v9.9.9", public=("v9.9.8", "v10.0.0-rc.1")):
            work = Path(tempfile.mkdtemp())
            self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(work)], check=False))
            (work / "bin").mkdir()
            (work / "scripts").mkdir()
            (work / "bin" / "gh").write_text(stub.replace("v9.9.9", tag).replace('case "$*" in\n', 'case "$*" in\n' + self._stub_releases(work, public) + "\n", 1))
            (work / "bin" / "gh").chmod(0o755)
            (work / "scripts" / "release-bind-draft.sh").write_text("#!/bin/bash\n")
            (work / "scripts" / "release-bind-draft.sh").chmod(0o755)
            (work / "state").mkdir()
            (work / "state" / "id").write_text(release_id + "\n")
            (work / "step.sh").write_text("set -euo pipefail\nsleep() { :; }\nverify_dir=$PWD/vd; mkdir -p vd\n" + fragment)
            env = dict(os.environ, PATH=f"{work / 'bin'}:{os.environ['PATH']}", LOG=str(work / "log"),
                       STATE=str(work / "state"), TAG_OF_ID=tag_of_id, TAG_AFTER=tag_after, DRAFT_AFTER=draft_after, DRAFT_BEFORE=draft_before, GITHUB_REF_NAME=tag,
                       GITHUB_REPOSITORY="o/r", FROZEN="/frozen", GITHUB_OUTPUT=str(work / "output"))
            result = subprocess.run(["bash", "step.sh"], cwd=work, env=env, capture_output=True, text=True)
            log = (work / "log").read_text() if (work / "log").exists() else ""
            # The pointers wait for this output, so it exists exactly when the step succeeded.
            output = (work / "output").read_text() if (work / "output").exists() else ""
            self.assertEqual(output, f"published=true\nrelease_id={release_id}\n" if result.returncode == 0 else "")
            return result.returncode, log

        # A malformed ID, or an ID whose release is another tag's, stops the step
        # before anything is published.
        for release_id, tag in (("abc", "v9.9.9"), ("", "v9.9.9"), ("101", "v9.9.8")):
            code, log = run_fragment(release_id, tag)
            self.assertNotEqual(code, 0, (release_id, tag))
            self.assertNotIn("draft=false", log, (release_id, tag))
        # Publication edits release 101 by ID and never by tag.
        code, log = run_fragment("101")
        self.assertEqual(code, 0, log)
        self.assertIn("gh api -X PATCH repos/o/r/releases/101 -F draft=false -F prerelease=false -f make_latest=true", log)
        # Only the newest stable version becomes the latest release.
        for tag, public, label in (("v9.8.5", ("v9.9.9",), "false"), ("v10.0.0-rc.1", ("v9.9.9",), "true"), ("v0.1.0-preview.1", (), "true")):
            code, log = run_fragment("101", tag_of_id=tag, tag_after=tag, tag=tag, public=public)
            self.assertEqual(code, 0, log)
            self.assertIn(f"-F draft=false -F prerelease={label} -f make_latest=false", log, tag)
        # An unreadable release listing publishes nothing.
        code, log = run_fragment("101", public=None)
        self.assertNotEqual(code, 0)
        self.assertNotIn("draft=false", log)
        self.assertNotIn("release edit", log)
        self.assertEqual(log.count("gh release view"), 1)
        self.assertNotIn("draft=true", log)
        # Review R20-F1: the same release retagged after publication changes the
        # snapshot, so the step fails and withdraws it by ID.
        code, log = run_fragment("101", tag_after="v9.9.8")
        self.assertNotEqual(code, 0)
        self.assertIn("gh api -X PATCH repos/o/r/releases/101 -F draft=true", log)
        # Review R21-F1: tag and assets unchanged but the release is a draft
        # again after the publish edit; the step must not report success.
        code, log = run_fragment("101", draft_after="true")
        self.assertNotEqual(code, 0)
        # Review R22-F1: a rerun that reads the release as already public
        # never sends a publish edit, and still passes the after checks.
        code, log = run_fragment("101", draft_before="false")
        self.assertEqual(code, 0, log)
        self.assertNotIn("draft=false", log)

    def test_promotion_is_separate_protected_and_signature_gated(self) -> None:  # noqa: PLR0915
        parsed = load_workflow(WORKFLOW)
        build = parsed["jobs"]["release-build"]
        promote = parsed["jobs"]["release-promote"]
        self.assertEqual(promote["needs"], ["release-tests", "release-build", "release-freeze", "release-receipt-check"])
        self.assertEqual(promote["environment"], "release-promotion")
        self.assertEqual(promote["permissions"], {"contents": "write", "packages": "write", "actions": "read"})

        build_runs = self._job_runs("release-build")
        promote_runs = self._job_runs("release-promote")
        publish = parsed["jobs"]["release-publish"]
        publish_runs = self._job_runs("release-publish")
        # Consumer-facing publishes wait for promotion, attestation, and the
        # digest-verified chart publication; any failure leaves a draft.
        # release-freeze supplies the frozen manifest the publishing step re-binds
        # the draft assets to before leaving draft.
        self.assertEqual(publish["needs"], ["release-promote", "release-attest-chart", "release-publish-chart", "release-freeze", "release-receipt-check"])
        self.assertNotIn("if", publish, "publish must require both successful dependencies")
        self.assertEqual(publish["permissions"], {"contents": "write"})
        self.assertNotIn("environment", publish)
        build_script = "\n".join(script for _, script in build_runs)
        for forbidden in (
            "helm push ",
            "gh release edit ",
            "git push origin ",
            "repos/luckyPipewrench/homebrew-tap/contents/",
            '"${repository}:${version}"',
            '"${repository}:latest"',
        ):
            self.assertNotIn(forbidden, build_script)

        names = [name for name, _ in promote_runs]
        verify = names.index("Verify release manifest signature before promotion")
        inputs_verified = names.index("Verify promotion image inputs")
        for public_write in (
            "Promote verified image manifests",
        ):
            self.assertLess(verify, names.index(public_write))
            self.assertLess(inputs_verified, names.index(public_write))
        publish_names = [name for name, _ in publish_runs]
        self.assertEqual(
            publish_names,
            [
                "Verify Go version",
                "Preflight Homebrew tap credential",
                # Every customer pointer moves after the release is public.
                "Reverify the release manifest signature and publish",
                "Publish Homebrew formula",
                "Update floating major tag for GitHub Action",
                "Verify post-publish pointers",
            ],
        )
        preflight_steps = parsed["jobs"]["release-preflight"]["steps"]
        fetch_step = next(s for s in preflight_steps if s.get("name") == "Fetch default branch for floating-tag workflow preflight")
        self.assertIn("refs/heads/main:refs/remotes/origin/main", fetch_step["run"])
        gate_step = next(s for s in preflight_steps if s.get("name") == "Release-readiness gate")
        self.assertEqual((gate_step.get("env") or {}).get("PIPELOCK_RELEASE_BASE_REF"), "refs/remotes/origin/main")
        self.assertEqual((gate_step.get("env") or {}).get("GH_TOKEN"), "${{ github.token }}")
        self.assertEqual(parsed["jobs"]["release-preflight"]["permissions"], {"contents": "read"})
        for consumer_write in (
            "Publish Homebrew formula",
            "Reverify the release manifest signature and publish",
            "Update floating major tag for GitHub Action",
        ):
            self.assertNotIn(consumer_write, names)

        self.assertIn("actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9", self.workflow)
        self.assertIn("actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333", self.workflow)

        # These two were positional (`build["steps"][-1]`, `promote["steps"][3]`).
        # A positional index starts passing for the wrong reason the moment a
        # step is inserted ahead of it, and it never expressed the property that
        # matters. Look the steps up by name and assert the ordering instead.
        build_step_names = [step.get("name", "") for step in build["steps"]]
        save = build["steps"][build_step_names.index("Save promotion inputs")]
        self.assertEqual(save["with"]["retention-days"], 7)
        self.assertEqual(save["with"]["if-no-files-found"], "error")
        self.assertTrue(save["with"]["overwrite"] is True)
        self.assertEqual(
            [line.strip() for line in save["with"]["path"].split("\n") if line.strip()],
            [
                "dist/homebrew/Formula/pipelock.rb",
                "dist-chart/pipelock-*.tgz",
                "dist/release-images.json",
            ],
        )
        self.assertLess(
            build_step_names.index("Verify promotion inputs are complete"),
            build_step_names.index("Save promotion inputs"),
        )
        completeness = dict(build_runs)["Verify promotion inputs are complete"]
        for required in (
            "dist/release-images.json",
            "dist-chart -maxdepth 1 -name 'pipelock-*.tgz'",
            "dist/homebrew/Formula/pipelock.rb",
        ):
            self.assertIn(required, completeness)

        promote_step_names = [step.get("name", "") for step in promote["steps"]]
        login = promote_step_names.index("Login to GHCR for promotion")
        self.assertLess(login, promote_step_names.index("Promote verified image manifests"))
        login_step = promote["steps"][login]
        self._assert_action_pin(login_step, "docker/login-action")
        self.assertEqual(login_step["with"]["registry"], "ghcr.io")
        download = promote_step_names.index("Download promotion inputs")
        for consumer in (
            "Verify release manifest signature before promotion",
            "Verify promotion image inputs",
            "Promote verified image manifests",
            "Stage Helm chart locally",
        ):
            self.assertLess(download, promote_step_names.index(consumer))
        publish_step_names = [step.get("name", "") for step in publish["steps"]]
        self.assertLess(
            publish_step_names.index("Download promotion inputs"),
            publish_step_names.index("Publish Homebrew formula"),
        )

        self.assertIn(
            'test "$("$tool_dir/crane" version)" = "${CRANE_VERSION#v}"',
            self.workflow,
        )
        input_checks = dict(promote_runs)["Verify promotion image inputs"]
        self.assertIn("pipelock-release-images-v1", input_checks)
        self.assertIn('git rev-parse "${GITHUB_REF_NAME}^{}"', input_checks)
        self.assertIn("expected 4 Homebrew archive checksums", input_checks)
        self.assertIn("does not match signed release.json", input_checks)

        # Every promotion input is proven present before the first public write,
        # not when the step that consumes it finally runs. A presence check that
        # lives in the consuming step fails with images already promoted.
        self.assertIn("dist/homebrew/Formula/pipelock.rb", input_checks)
        self.assertIn("dist-chart -maxdepth 1 -name 'pipelock-*.tgz'", input_checks)
        self.assertLess(
            promote_step_names.index("Verify promotion image inputs"),
            promote_step_names.index("Promote verified image manifests"),
        )
        expected_outputs = {
            "pipelock_index": "pipelock_index",
            "pipelock_init_index": "pipelock_init_index",
            "license_service_index": "license_service_index",
            "pipelock_amd64": "pipelock_amd64",
            "pipelock_arm64": "pipelock_arm64",
            "pipelock_init_amd64": "pipelock_init_amd64",
            "pipelock_init_arm64": "pipelock_init_arm64",
            "license_service_amd64": "license_service_amd64",
            "license_service_arm64": "license_service_arm64",
        }
        self.assertEqual(
            build["outputs"],
            {
                "image_namespace": "${{ needs.release-preflight.outputs.image_namespace }}",
                "receipt_archive_id": "${{ steps.receipt-archive.outputs.artifact-id }}",
                **{
                    output: f"${{{{ steps.platform-digests.outputs.{step_output} }}}}"
                    for output, step_output in expected_outputs.items()
                },
            },
        )
        for output in expected_outputs:
            self.assertIn(f"needs.release-build.outputs.{output}", self.workflow)
        for digest_name in (
            "PIPELOCK_AMD64_DIGEST",
            "PIPELOCK_ARM64_DIGEST",
            "PIPELOCK_INIT_AMD64_DIGEST",
            "PIPELOCK_INIT_ARM64_DIGEST",
            "LICENSE_SERVICE_AMD64_DIGEST",
            "LICENSE_SERVICE_ARM64_DIGEST",
        ):
            self.assertIn(digest_name, input_checks)
        self.assertIn("^sha256:[a-f0-9]{64}$", input_checks)

        undraft_cmd = 'gh api -X PATCH "$release_api" -F draft=false -F prerelease="$prerelease" -f make_latest="$make_latest" > /dev/null'
        verify_cmd = "go run ./cmd/pipelock-release-manifest --verify --manifest"
        promotion_steps = [
            script
            for name, script in publish_runs
            if name == "Reverify the release manifest signature and publish"
        ]
        self.assertEqual(len(promotion_steps), 1, "expected exactly one promotion step")
        promotion_lines = self._executable_lines(promotion_steps[0])

        # The release must leave draft in exactly one place. An undraft anywhere
        # else could publish before verification while a check scoped to this
        # step still passed.
        undrafting_steps = [
            (job_name, name)
            for job_name in parsed["jobs"]
            for name, script in self._job_runs(job_name)
            if any("draft=false" in line for line in self._executable_lines(script))
        ]
        self.assertEqual(
            undrafting_steps,
            [("release-publish", "Reverify the release manifest signature and publish")],
            f"draft removal must happen only in the promotion step, found {undrafting_steps}",
        )

        # Both commands must EXECUTE here, not merely appear, and the verifier
        # must be able to stop the publish. `... --verify --manifest x || true`
        # starts with the verifier and permits an invalid signature through, so
        # the line is required to be the canonical command exactly: no shell
        # operator, no error suppression, no redirection appended to it.
        canonical_verify = f'{verify_cmd} "$verify_dir/release.json"'
        verify_at = [i for i, line in enumerate(promotion_lines) if canonical_verify in line]
        undraft_at = [i for i, line in enumerate(promotion_lines) if undraft_cmd in line]
        self.assertEqual(len(verify_at), 1, "promotion step must run the verifier exactly once")
        self.assertEqual(len(undraft_at), 1, "promotion step must undraft exactly once")
        for i in verify_at:
            self.assertNotRegex(
                promotion_lines[i],
                r"(\|\||&&|;|\||>|<|\btrue\b)",
                f"release-gating command must fail closed, found: {promotion_lines[i]}",
            )
        self.assertEqual(promotion_lines[verify_at[0]], canonical_verify)
        # Undraft runs inside `if !`: a failed edit may still have published (a
        # lost response), so its failure branch fails the step rather than exiting
        # before any reconciliation, and tries to return the release to draft.
        # Only a release this attempt found in draft is published (review
        # R22-F1): a public rerun sends no publish edit at all.
        self.assertEqual(promotion_lines[undraft_at[0]], f'if [ "$was_draft" = true ] && ! {undraft_cmd}; then')
        # The same reporting withdrawal as the post-publication branches, so a
        # failed restore says the release may still be public.
        self.assertEqual(promotion_lines[undraft_at[0] + 1], 'state="$(withdraw)"')
        self.assertIn("${state}", promotion_lines[undraft_at[0] + 2])
        self.assertEqual(promotion_lines[undraft_at[0] + 3], "exit 1")
        # The draft state comes from the same read as the bound snapshot.
        was_draft_at = [i for i, text in enumerate(promotion_lines)
                        if text == 'was_draft="$(jq -r \'.[1]\' <<< "$state_before")"']
        self.assertEqual(len(was_draft_at), 1)
        self.assertLess(was_draft_at[0], undraft_at[0])
        self.assertLess(verify_at[0], undraft_at[0])
        self.assertNotIn("- name: Publish GitHub release", self.workflow)

        # Draft assets can change after the binding read them. The asset
        # identities read before the binding must be the ones attached after
        # publication, or the step fails and tries to return the release to draft.
        def index_of(line):
            found = [i for i, text in enumerate(promotion_lines) if text == line]
            self.assertEqual(len(found), 1, line)
            return found[0]

        state_before_at = index_of('state_before="$(release_state)"')
        bound_at = index_of('bound="$(jq -c \'del(.[1])\' <<< "$state_before")"')
        self.assertLess(state_before_at, bound_at)
        # The checked downloads must hash to this snapshot's GitHub digests
        # (review R4-F1: identities alone cannot bind the bytes checked).
        snapshot_at = index_of("jq -c '.[1]' <<< \"$bound\" > \"$verify_dir/assets.json\"")
        bind_at = index_of('scripts/release-bind-draft.sh "$GITHUB_REF_NAME" "$FROZEN" "$verify_dir/assets.json"')
        self.assertLess(snapshot_at, bind_at)
        # The re-read runs inside `if`, so a failed read cannot exit before the
        # step tries to return the release to draft.
        published_at = index_of('if state_after="$(release_state)" && published="$(jq -c \'del(.[1])\' <<< "$state_after")"; then')
        unreadable_at = index_of('if [ -z "$published" ]; then')
        compare_at = index_of('if [ "$published" != "$bound" ]; then')
        # An unreadable listing is unknown, and a changed one is a swap: both
        # fail and try to return the release to draft (review R6-F1), whatever
        # was_draft says. A failed withdrawal is reported, not silent.
        # The withdrawal acts on the release ID read before publishing, so it
        # cannot reach a different release later created under the same tag,
        # and its API output is discarded so it cannot become part of the
        # captured state in the error annotation (review R9-F1).
        release_id_at = index_of('release_id="$(gh release view "$GITHUB_REF_NAME" --json databaseId --jq .databaseId)"')
        release_api_at = index_of('release_api="repos/${GITHUB_REPOSITORY}/releases/${release_id}"')
        self.assertLess(release_id_at, release_api_at)
        # Review R19-F1: reads, publication and withdrawal all address the same
        # release ID; only the ID itself is looked up by tag.
        tag_lookups = [text for text in promotion_lines
                       if "gh release view" in text or "gh release edit" in text]
        self.assertEqual(tag_lookups, ['release_id="$(gh release view "$GITHUB_REF_NAME" --json databaseId --jq .databaseId)"'])
        withdraw_at = index_of('if gh api -X PATCH "$release_api" -F draft=true > /dev/null; then')
        self.assertEqual(promotion_lines[withdraw_at - 1], "withdraw() {")
        self.assertIn("may still be public", promotion_lines[withdraw_at + 3])
        self.assertLess(release_id_at, withdraw_at)
        self.assertLess(withdraw_at, undraft_at[0])
        self.assertNotIn("--draft=true", "\n".join(promotion_lines))
        withdraw_calls = [i for i, text in enumerate(promotion_lines) if text == 'state="$(withdraw)"']
        self.assertEqual(len(withdraw_calls), 3)
        withdraw_calls = withdraw_calls[1:]
        self.assertLess(bound_at, bind_at)
        self.assertLess(bind_at, undraft_at[0])
        self.assertLess(undraft_at[0], published_at)
        self.assertLess(published_at, unreadable_at)
        self.assertEqual(withdraw_calls[0], unreadable_at + 1)
        self.assertEqual(promotion_lines[unreadable_at + 4], "exit 1")
        self.assertLess(withdraw_calls[0], compare_at)
        self.assertEqual(withdraw_calls[1], compare_at + 1)
        self.assertEqual(promotion_lines[compare_at + 5], "exit 1")
        self.assertNotIn("was_draft", "\n".join(promotion_lines[unreadable_at:compare_at + 6]))
        self.assertNotIn('published="$(assets)"', promotion_lines)
        self.assertIn("[.tag_name, .draft, ([.assets[] | [.name, .id, .size, .digest]] | sort)]", promotion_steps[0])
        public_at = index_of('if [ "$(jq -r \'.[1]\' <<< "$state_after")" != false ]; then')
        self.assertLess(compare_at, public_at)
        self.assertEqual(promotion_lines[public_at + 2], "exit 1")

        # The same fail-closed treatment for the PRE-promotion gate. Only the
        # publish step was checked this way, so `--verify ... || true` in the
        # first gate would have passed every assertion in this file while
        # letting an unverifiable manifest reach the image promotion below it.
        prepromotion_steps = [
            script
            for name, script in promote_runs
            if name == "Verify release manifest signature before promotion"
        ]
        self.assertEqual(len(prepromotion_steps), 1, "expected one pre-promotion gate")
        prepromotion_lines = self._executable_lines(prepromotion_steps[0])
        pre_verify_at = [
            i for i, line in enumerate(prepromotion_lines) if canonical_verify in line
        ]
        self.assertEqual(
            len(pre_verify_at), 1, "pre-promotion gate must run the verifier exactly once"
        )
        self.assertEqual(prepromotion_lines[pre_verify_at[0]], canonical_verify)

        # A good signature over the WRONG release still verifies: the verifier
        # checks the signature and the keyring, never which release the manifest
        # describes. Signing is offline and manual, so both gates must bind the
        # verified manifest to the tag and commit being promoted.
        tag_bind = 'test "$manifest_tag" = "$GITHUB_REF_NAME" || {'
        commit_bind = (
            'test "$manifest_commit" = "$(git rev-parse "${GITHUB_REF_NAME}^{}")" || {'
        )
        for job_runs, gate in (
            (promote_runs, "Verify release manifest signature before promotion"),
            (publish_runs, "Reverify the release manifest signature and publish"),
        ):
            gate_steps = [script for name, script in job_runs if name == gate]
            self.assertEqual(len(gate_steps), 1, f"expected one {gate} step")
            lines = self._executable_lines(gate_steps[0])
            self.assertIn('manifest_tag="$(jq -r .tag "$verify_dir/release.json")"', lines)
            self.assertIn(
                'manifest_commit="$(jq -r .commit "$verify_dir/release.json")"', lines
            )
            self.assertIn(tag_bind, lines)
            self.assertIn(commit_bind, lines)

        # In the publish step the binding has to sit between the verification and
        # the undraft, or the release goes public before anything checked that
        # the signed manifest belongs to this tag.
        tag_bind_at = [i for i, line in enumerate(promotion_lines) if line == tag_bind]
        self.assertEqual(len(tag_bind_at), 1)
        self.assertLess(verify_at[0], tag_bind_at[0])
        self.assertLess(tag_bind_at[0], undraft_at[0])

        self.assertIn('release_commit="$(git rev-parse "${GITHUB_REF_NAME}^{}")"', self.workflow)
        self.assertNotIn('-commit "$GITHUB_SHA"', self.workflow)
        self._assert_attestation_contract(parsed)
        self.assertIn('diff -ru "$candidate_dir/pipelock" "$existing_dir/pipelock"', self.workflow)
        self.assertIn(
            'cmp -s "$chart_archive" "$existing_dir/pipelock-${chart_version}.tgz"',
            self.workflow,
        )
        self.assertIn('test "$chart_app_version" = "$app_version"', self.workflow)
        homebrew = dict(publish_runs)["Publish Homebrew formula"]
        self.assertLess(
            homebrew.index('newest="$(GH_TOKEN="$RELEASE_READ_TOKEN" scripts/release-is-newest.sh "$TAG_NAME")"'),
            homebrew.index("gh api --method PUT"),
        )
        digest_vars = {
            "pipelock": "PIPELOCK_INDEX_DIGEST",
            "pipelock_init": "PIPELOCK_INIT_INDEX_DIGEST",
            "license_service": "LICENSE_SERVICE_INDEX_DIGEST",
        }
        for name, repository_name in PLATFORM_ARTIFACTS.items():
            self.assertIn(
                f'-image "{BUNDLE_NAMES[name]}={WORKFLOW_NAMESPACE}/{repository_name}@${{{digest_vars[name]}}}"',
                self.workflow,
            )
        self.assertIn("dist/release-images.json", self.workflow)

    def test_helm_chart_attestation_is_confined_and_fail_closed(self) -> None:
        """The chart is attested by digest in a job that holds the signing
        permissions only for GitHub's first-party attestation action."""
        parsed = load_workflow(WORKFLOW)
        promote = parsed["jobs"]["release-promote"]
        self.assertNotIn("id-token", promote["permissions"])
        self.assertNotIn("attestations", promote["permissions"])
        self.assertEqual(
            promote["outputs"]["chart_digest"],
            "${{ steps.stage-helm-chart.outputs.chart_digest }}",
        )
        stage = next(step for step in promote["steps"] if step.get("id") == "stage-helm-chart")
        self.assertIn("crane registry serve", stage["run"])
        self.assertIn("crane pull --insecure --format=oci", stage["run"])
        self.assertIn('helm push "$chart_archive" oci://127.0.0.1:5000/charts --plain-http', stage["run"])
        self.assertNotIn('helm push "$chart_archive" oci://ghcr.io', stage["run"])
        self.assertNotIn("crane push", stage["run"])
        # The staged digest comes from Helm; a rerun may reuse an existing
        # public digest only after comparing the published archive.
        extract = """awk '$1 == "Digest:" { print $2 }'"""
        self.assertIn(f'printf \'%s\\n\' "$stage_output" | {extract}', stage["run"])
        self.assertIn(f'printf \'%s\\n\' "$chart_lookup_output" | {extract}', stage["run"])
        self.assertIn('cmp -s "$chart_archive" "$existing_dir/pipelock-${chart_version}.tgz"', stage["run"])
        self.assertIn('echo "chart_digest=${chart_digest}" >>"$GITHUB_OUTPUT"', stage["run"])
        saved = next(step for step in promote["steps"] if step.get("name") == "Save staged Helm chart OCI layout")
        self.assertEqual(saved["with"]["name"], "staged-helm-chart-oci")

        attest_job = parsed["jobs"]["release-attest-chart"]
        self.assertEqual(attest_job["needs"], ["release-promote"])
        self.assertEqual(
            attest_job["permissions"],
            {"contents": "read", "id-token": "write", "attestations": "write"},
        )
        self.assertNotIn("continue-on-error", attest_job)
        uses = [step["uses"] for step in attest_job["steps"] if "uses" in step]
        self.assertTrue(uses)
        for action in uses:
            self.assertTrue(
                action.startswith("actions/attest-build-provenance@"),
                f"{action} runs in the job that holds id-token: write",
            )
        attest = next(step for step in attest_job["steps"] if step.get("id") == "attest-helm-chart")
        self.assertEqual(
            attest["with"]["subject-digest"],
            "${{ needs.release-promote.outputs.chart_digest }}",
        )
        self.assertNotIn("push-to-registry", attest["with"])
        self._assert_attestation_contract(parsed)

        chart_publish = parsed["jobs"]["release-publish-chart"]
        self.assertEqual(chart_publish["needs"], ["release-promote", "release-attest-chart"])
        self.assertEqual(chart_publish["permissions"], {"contents": "read", "packages": "write", "attestations": "read"})
        self.assertNotIn("continue-on-error", chart_publish)
        self.assertNotIn("if", chart_publish)
        publish_step = next(step for step in chart_publish["steps"] if step.get("name") == "Publish and verify attested Helm chart")
        self.assertIn('crane push dist-chart-oci "$target"', publish_step["run"])
        self.assertIn('test "$(crane digest "$target")" = "$CHART_DIGEST"', publish_step["run"])
        self.assertIn('gh attestation verify "oci://${target}"', publish_step["run"])
        self.assertIn('helm registry login ghcr.io', publish_step["run"])
        missing_tag = re.search(r"elif grep -qiE '([^']+)'", publish_step["run"])
        self.assertIsNotNone(missing_tag)
        matcher = re.compile(missing_tag.group(1), re.IGNORECASE)
        for error in (
            "GET manifest: MANIFEST_UNKNOWN",
            "GET package: NAME_UNKNOWN",
        ):
            self.assertRegex(error, matcher)
        self.assertNotRegex("HEAD request: unexpected status code 404 Not Found", matcher)
        self.assertNotRegex("DENIED: access to package denied", matcher)
        self.assertEqual(
            publish_step["env"]["CHART_DIGEST"],
            "${{ needs.release-promote.outputs.chart_digest }}",
        )

        # Nothing a consumer reads may move before the attestation succeeds.
        publish_job = parsed["jobs"]["release-publish"]
        self.assertIn("release-attest-chart", publish_job["needs"])
        self.assertIn("release-publish-chart", publish_job["needs"])
        self.assertNotIn("id-token", publish_job["permissions"])
        self.assertNotIn("attestations", publish_job["permissions"])
        for job_name in ("release-promote", "release-attest-chart", "release-publish-chart"):
            script = "\n".join(run for _, run in self._job_runs(job_name))
            for consumer_write in (
                'gh release edit "$GITHUB_REF_NAME" --draft=false',
                "repos/luckyPipewrench/homebrew-tap/contents/",
                'git push origin "$floating_ref"',
                "scripts/release-floating-tag.sh",
            ):
                self.assertNotIn(consumer_write, script, f"{consumer_write} runs in {job_name}")

if __name__ == "__main__":
    unittest.main()
